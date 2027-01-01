# CellCore v7 | Implementation and release plan

27 December 2026 · Baseline 6.2.1-1 · main at `d93e00dd1cd802fde1f46a32c360ab95d562bb5d`. The goal is to verify the customer path, explain degradation and improve recovery without making the modem depend on an external controller. Begin with V7-00, a tests-only change. This plan does not authorize a deployment.

## Release boundary

| Scope | Commitment |
|---|---|
| 7.0 core | Per-family service evidence, serialized recovery, incident history, replay, diagnostic recommendations, router contract and a coherent offline UI. |
| Evidence-gated | Publish sustainable capacity and a 30-second forecast only for qualified cases. Shadow proposals by default. Assisted local shaping only after a controlled trial, sole ownership and explicit consent. |
| Separate preview | Host-only controller for opt-in inventory, read-only drift and incident correlation. No remote writes. Remove it from packaging if not independently qualified. |
| Later 7.x | Autonomous shaping after controlled validation, new hardware/carriers, enterprise SSO, managed upgrades, approved policy distribution and richer reporting. No autonomous radio reconfiguration in 7.0. |

## Execution board

Each file is a stand-alone implementation handoff with source evidence, changes in order, scope, tests and stop conditions. Numbers in the dependency column correspond to stage IDs. M means one bounded workstream and L requires multiple reviewable changes. READY means eligible to start, not tested. Update status to IN PROGRESS, BLOCKED with reason, DONE with evidence, or DEFERRED with owner.

| Stage | Outcome | Depends on | Effort/risk | Status |
|---|---|---|---|---|
| [V7-00](000-baseline.md) | Freeze the v6 baseline | None | M/Low | IN PROGRESS: Duplicate evidence and stale Brotli rejected locally; 50 assets verified (422,057 bytes, isolated build). mgateway0 read-only CPU, ELF and kernel compatibility preflight passed. 63 staging slots, v6 peak per-process RssAnon 3,836 KiB. Candidate execution, v7 memory, real mux selection and hardware acceptance pending. See docs/evidence/v7/mgateway0-compatibility.md in integration tree. |
| [V7-01](001-state.md) | Separate connected from verified | 00 for acceptance | L/Medium | IN PROGRESS: native daemon and metrics integrated locally; acceptance pending |
| [V7-02](002-coordinator.md) | Serialize radio and recovery actions | 01 for integration | L/High | IN PROGRESS: Integrated baseline 1314 Rust tests passed. Isolated nested pause and SIM generation regressions under test. Exclusive production ownership, emergency transfer and hardware checks pending. |
| [V7-03](003-assurance.md) | Verify services and record incidents | 01 for integration | L/Medium | IN PROGRESS: Transport incidents, read API and checkpoint drift guards integrated. Isolated assurance 19 plus dual-stack round trip passed; 32/32 directory displacement repeats. No production wire enforcement, runtime scheduling or hardware credit. |
| [V7-04](004-replay.md) | Replay decisions deterministically | 02, 03 | L/Low | IN PROGRESS: Shared transport, false-verification rejection and DNS ledger replay integrated locally. Nine traces repeat in isolation. More coordinator and service scenarios needed. |
| [V7-05](005-capacity.md) | Forecast sustainable capacity | 04 | L/Medium | IN PROGRESS: Directional model, scorer, Wilson intervals and cached PHY observations integrated locally. No independent later incidents, calibrated adapter or qualified forecast. Promotion disabled. |
| [V7-06](006-diagnosis.md) | Rank causes and explain uncertainty | 05 | M/Medium | IN PROGRESS: Versioned rules, incident API and CLI integrated locally. 27 synthetic controls and focused daemon test pass in isolation. No typed live facts or field accuracy credit. |
| [V7-07](007-policy.md) | Prove policy safety in shadow mode | 02, 06 | L/High | IN PROGRESS: Inert review and rollback model integrated locally. No live writer, real durable recovery or ownership proof. Assist and Autonomous disabled. |
| [V7-08](008-router.md) | Verify the customer path with Route10 | 03, 07 | L/High | IN PROGRESS: Integrated independent bearer binding and reserved-route denial; strict parser under test only. No issued reporter, live report or customer verification yet. |
| [V7-09](009-controller.md) | Ship a read-only fleet preview separately | 01, 02, 03 | L/Medium | IN PROGRESS: SQLite migration and synthetic offline storage only. 100 simulated devices, gap retention and restore passed. Rust package, authorization, audit, ingestion, enrollment and independent acceptance pending. Not packaged. |
| [V7-10](010-studio.md) | Make one verdict visible everywhere | 06, 07, 08 | L/Medium | IN PROGRESS: Integrated shared verdict, scoped transport card, expiry and keyboard timeline. 102 frontend and 5 mock browser tests passed including phone sunlight. Remaining accessibility, real evidence and hardware acceptance pending. |
| [V7-11](011-qualification.md) | Qualify and promote one immutable build | 00–08, 10; 09 if shipped | L/High | PREPARATION ONLY: Release guard rejects failed Git inspection and hidden untracked files. 96 offline release tests and 222 synthetic negative cases passed separately. Actual release artifacts, independent evidence, hardware, rollback and approvals outstanding. No fixed-duration gate. |

## Local implementation checkpoints · 27 December 2026

These are uncommitted changes in sibling worktrees based on d93e00d, not successive commits. Continue from **CellCore-v7-local / integ/v7-local**, which combines the work below. Do not reapply individual patches.

- **Combined candidate:** 1,117 daemon tests plus 11 model tests passed, 7 ignored. Staged web 422,033 bytes. Local CI now enforces the inclusive 12 MiB and 640 KiB limits and rejects one extra byte. V7-01 alone built to 10,887,032 bytes (+4,480 vs v6, 1,695,880 left); combined ARM build must be checked independently. No hardware deployment.

- **CellCore-v7-state / integ/v7-state:** Generation-scoped evidence from existing native probes. New evidence and age gauges; legacy values unchanged. 1,111 daemon tests and 7 model tests passed, 7 ignored. Includes the two V7-00 compatibility tests and fixture. No new polling. The active gateway TTL is 13 s, standby 123 s. A probe that reaches its deadline does not refresh an earlier result. No downstream verification without router evidence.
- **CellCore-v7-coordinator / integ/v7-coordinator:** Six standalone Rust contract tests passed. The safety module is test-only. Inventory in docs/SAFETY.md. Verify journal ownership, timeout supervision and safe handoff before changing the emergency path.
- **CellCore-v7-assurance / integ/v7-assurance:** Model-only branch uses the V7-01 crate as a prerequisite. Four incident tests plus the original seven passed; model Clippy clean. Only integrate incidents.rs and the module declaration on top of V7-01. No active traffic, new endpoints, background collection or persistent writes.
- **Reversal:** Keep these worktrees isolated to leave v6 tracked code and both gateways unchanged. Do not discard uncommitted work. Only qualify the exact integrated build, never a component's size or a staging reading in place of production data.

## V7-00 qualification record · 27 December 2026

Tests and evidence are in the isolated sibling worktree `CellCore-v7-baseline` on `integ/v7-baseline`, not merged into main. See `docs/evidence/v7/baseline.md` there. Eight scenarios passed; a stale generation was rejected. The locked Rust run passed 1,105 with seven ignored, both focused tests passed, and 93 frontend tests passed. The ARM64 daemon and complete web payload fit the revised v7 targets.

### V7 resource budget

| Resource | Inclusive v7 target | Measured baseline | Remaining budget |
|---|---:|---:|---:|
| Stripped static ARM64 daemon | 12 MiB (12,582,912 bytes) | 10,882,552 bytes | 1,700,360 bytes |
| Complete staged `/www` | 640 KiB (655,360 bytes) | 422,033 bytes | 233,327 bytes |
| Steady-state daemon RssAnon | 6 MiB (6,144 KiB) | Staging only; production RssAnon pending | Unknown |

Measure every regular file after `rl_stage_package`, including Brotli assets, uncompressed files, HTML, fonts and icons. Do not count the raw build directory or use the archive size. These targets are ceilings, not a requirement to consume the spare space.

**Production reference: mgateway1.** VictoriaMetrics, 24 h ending 2026-12-27 17:51 UTC: 2,880 process RSS samples, min/p95/max 13,807,616 / 13,987,840 / 14,016,512 bytes. Total RSS does not establish anonymous memory. Staging measurements are separate. Hardware checks do not block isolated development. Verify working memory, flash availability and safe upgrade and rollback space before enabling new collectors. The old frontend reduction is no longer required. The v6 CI daemon limit (10.5 MiB), original 400 KiB partial web audit and V7-00 strict full-web check are historical enforcement rules, not the revised v7 targets. Align enforcement in a separate reviewed implementation change before relying on CI to enforce v7.

## Milestones and ownership

1. **Qualification:** Freeze legacy formats and prove the baseline first. Divide V7-00 into fixture and golden tests, resource accounting, then field measurements. Do not alter live behavior. Confirm hardware headroom before enabling new collectors.
2. **Alpha:** After 01 merge, run 02 and 03 in parallel with one designated integration owner serializing changes to main.rs, Cargo.lock, obs/api.rs and tokens.rs. Freeze event and clock contracts first. Join at 04. Require no regressions in current recovery before enabling any new action.
3. **Beta:** Follow 04 → 05 → 06 → 07 → 08 → 10. An unqualified forecast can meet the stage contract by explicitly reporting insufficient evidence. Never require a forecast to deliver basic diagnosis. Start 09 independently after 01–03. Draft router fixtures and UI mocks early, then test the real contract.
4. **Release candidate:** Freeze the integration head and qualify the same build, not a moving branch. Requalify affected scenarios after substantive changes. Assign separate engineering, device operations and release sign-offs. Keep software readiness, hardware qualification, public promotion and general availability distinct.
5. **GA:** Stage on mgateway0 first. Its SIM is installed but has no active plan. Use a separate live-SIM device for pre-publication carrier validation or stop for an explicitly approved canary exception. Publishing production updates main before upgrading mgateway1. That is not a private canary. An exception does not waive service or reliability checks. No minimum elapsed qualification period applies.

## Architecture contracts

- **Device:** Retain one static cellcored, QRTR first, Netlink, existing HAL and event ring, signed rollback and offline Studio. Extract only shared types and decisions into cellcore-model. Keep I/O out of reducers. No model training, time-series database or heavy ML runtime on the modem.
- **Host:** cellcore-replay shares decision code but uses virtual time and inert effects. Package cellcore-controller separately. Verify the edge dependency tree after each new package. Controller loss cannot disable local recovery.
- **Evidence:** Scope a service result to boot, generation, family, vantage, service, observation kind and monotonic time. Unknown is not failed. Exclude deprecated fallback gauges from new decisions. A prediction cannot promote a service to verified.
- **Safety:** Proposal → admission → exclusive lease → durable baseline → execution → independent verification → keep or restore → audit. No competing writers. Preserve existing emergency authority and pre-write partial restoration. Never disable USB/ADB.
- **Compatibility:** Keep v1 routes, 19+6 router fields and optional suffixes, CLI, zero-AT cached reads and PHY SSE. Add versioned contracts. New clients tolerate absent endpoints. Test N-1 with the actual v6 backup, not a guessed downgrade conversion.

## First vertical acceptance test

In passthrough the router owns IPv4. WDS says connected; gateway IPv6 succeeds. No router report yet. Expected: bearer connected, gateway IPv6 verified, customer IPv4 unverified. No reset, stale IPv4 carryover or green customer IPv4 verdict. A fresh cellular-bound router result verifies the client path. Let it expire: stale. Change SIM or generation: reject the old result. Repeat with healthy fiber but failed cellular IPv4. Compare the same trace across replay, API, new metrics and all four UI surfaces. The legacy gauge is a compatibility exception, never an input.

## Release scorecard

These are proposed thresholds, not measured results. Record build, firmware, scenario, denominator, time window, observations, owner and reversal for each gate. Mandatory unknowns block release; missing evidence for optional features disables them.

| Gate | Acceptance | Miss response |
|---|---|---|
| Correctness | Zero false verified states in required traces; every wrong generation rejected | Block core |
| Recovery | All critical crash/rollback cases pass; zero conflicting writes or disruptive optimizations on active failover | Block core |
| Resources | Steady RssAnon ≤6 MiB; daemon ≤12 MiB (12,582,912 bytes); complete staged /www ≤640 KiB (655,360 bytes); no extra status AT/forks, no unexplained memory growth | Block core |
| Reliability | During release-equivalent hardware, recovery and rollback tests, record restarts, gaps, flash writes and memory. Resolve unexplained restarts and investigate abnormal growth or missing evidence. No calendar wait. | Block GA on unresolved failures or missing evidence |
| Diagnosis | Target ≥90% top-three on independently labelled incidents, report unknowns by cause | Suppress unqualified classes |
| Prediction | Beat persistence at matched coverage; ≥90% precision and ≥80% recall for promoted alerts. Minimum 30 independent positives and 30 negatives per promoted class; report uncertainty | Keep shadow-only |
| Outcome | Target 50% fewer unnecessary recoveries/device-day and 30% lower median time to restored service versus comparable v6 cases | Withhold performance claims and autonomy without controlled evidence |
| Fleet | No local effect from 24-hour simulated outage; bounded queue, isolation and no duplicate rows | Remove preview |
| Release | N-1 restores operator access and service, hashes match staging, every previously usable path returns | Freeze rollout and restore |

Group by carrier, load, time, role, firmware and radio mode. Hold out complete later incidents, not adjacent samples. Deduplicate alerts per incident. Precision = correct alerts / alerts; recall = alerted incidents / eligible incidents. Report denominators, missing observations and confidence intervals. Measure median and p95 time from failure until two consecutive successful service confirmations. No zero-denominator passes. Historical replay cannot prove benefit from an unexecuted intervention.

## Integration gates

Run on a clean Linux builder with pinned toolchain, musl target, clang, llvm-ar, Node and Chromium. Use an isolated test environment for privileged checks. Run at baseline and integration, adding the final two checks only when their stages exist. Require zero exits and nonzero test counts.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
cargo deny check advisories licenses bans sources
npm ci
npm audit --omit=dev --audit-level=high
npm test
npm run build
# Measure the complete installed web payload.
(
  source scripts/lib/release-lib.sh
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  rl_stage_package "$PWD" "$PWD/target/aarch64-unknown-linux-musl/release/cellcored" "$PWD/dist" "$tmp/pkg"
  test -s "$tmp/pkg/root/www/login.html"
  web_bytes=$(find "$tmp/pkg/root/www" -type f -printf '%s\n' | awk '{sum += $1} END {print sum}')
  test "$web_bytes" -le 655360
)
scripts/ci/check-shell.sh
scripts/ci/check-versions.sh
scripts/ci/check-stale-names.sh
cargo build --locked -p cellcored
CELLCORE_BIN=$PWD/target/debug/cellcored scripts/tests/test-ssh.sh
python3 scripts/tests/test_feed_tools.py
bash scripts/tests/test-release.sh
bash scripts/tests/test-install.sh
bash scripts/tests/test-flash-and-bootstrap.sh
# From V7-04 and V7-10 respectively:
cargo run --locked -p cellcore-replay -- check tests/fixtures/v7
npx --no-install playwright test tests/v7-assurance.spec.ts
```

## Decisions not to reopen without new evidence

- **No rewrite or blanket crate split.** Keep size optimization and the existing allocator. Share only production decisions needed by host tools.
- **No local IPv4 probing in passthrough.** The modem lacks the client address. Neither fiber success nor IPv6 validates that path.
- **No blind watchdog removal.** Demonstrate emergency handoff before removing a fallback. No optimization should delay recovery.
- **No scheduled saturation tests, mandatory cloud or full SD-WAN replacement.** Protect the 40/day live speed-test cap. The upstream router owns routing. Engineering metrics are not a guarantee of market placement.
- **No automatic release.** Follow docs/SAFETY.md, docs/RELEASING.md and docs/ROLLBACK.md. Only scripts/release.sh may build and sign feeds. This document does not reserve a version or authorize a device change.
