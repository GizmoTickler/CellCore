# CellCore v7.0 Architectural, Safety & Reconciliation Decisions Ledger

**Branch:** `integ/v7` (reconciled from `recovery/v7-461592d` at `fcaf45e` + `origin/integ/v7-local` at `5dae6b7`)  
**Common Baseline:** `6.2.1-1` (`main` at `d93e00d`)

---

## D-01: Branch Reconciliation (`fcaf45e` + `5dae6b7` -> `integ/v7`)
- **Decision:** Create `integ/v7` from `recovery/v7-461592d` (`fcaf45e`, 38 recovered implementation files) and semantically merge all 24 roadmap, documentation, and evidence files from `origin/integ/v7-local` (`5dae6b7`) without modifying `main`, `staging`, or existing worktrees.
- **Rules applied:**
  - `PRIVACY.md` and `docs/evidence/v7/baseline.md` were byte-identical across both branches and retained verbatim.
  - The 19 disjoint files from `5dae6b7` (`plans/*`, `docs/controller.md`, `docs/route10-metrics.md`, `docs/evidence/v7/mgateway0-compatibility.md`, `docs/evidence/v7/release-manifest.md`, `crates/cellcore-replay/{README.md,CAPACITY.md}`) were taken verbatim.
  - `docs/API.md` and `docs/SAFETY.md` used the `5dae6b7` strict superset with explicit M0 baseline status notes distinguishing live endpoints from M1–M4 reconstruction targets.
  - `docs/evidence/v7/execution.md` retained the full `5dae6b7` journal with a prepended **Branch Reconciliation & Recovery** entry classifying `V7-00..V7-11` and post-17:08 claims.
- **Reason:** Preserves all verified recovered source code alongside the complete roadmap, safety contracts, and historical journal while keeping `main` and `staging` untouched.

## D-02: Version Freeze Until Release Candidate (M6 / V7-11)
- **Decision:** Keep `<version>-<revision>` strictly frozen at `6.2.1-1` across all six version-locked files (`crates/cellcored/Cargo.toml`, `Cargo.lock`, `package.json`, `package-lock.json`, `packaging/sdxpinn-cellcore/CONTROL/control`, `CHANGELOG.md`) through M0–M5, updating to `7.0.0-1` only at the immutable M6 RC stage.
- **Reason:** Prevents premature version drift, keeps `scripts/ci/check-versions.sh` green throughout development, and guarantees `<version>-<revision>` is never reused or burned before RC qualification.

## D-03: Coordinator Stop-Condition (`plans/002-coordinator.md`)
- **Decision:** Retain the existing bounded emergency radio-lock fallback unless safe cooperative cancellation and quiescence are proven across **all** competing writers (`cell_lock.rs`, `band_escape.rs`, `handlers/*`, `radio_tuning.rs`, `profiles.rs`, `revert.rs`, `mbn_trial.rs`, `qmi_loop.rs`). Timeout alone never grants a second physical writer.
- **Reason:** Deleting the emergency fallback before full writer serialization risks stranding a remote cellular gateway offline.

## D-04: Non-Autonomous Radio & Shaping Policy in 7.0
- **Decision:** Policy defaults to `Observe` (shadow `Recommend`); `Autonomous` radio reconfiguration or shaping remains disabled in 7.0. `Assist` shaping requires explicit owner consent, exclusive ownership, known standby role, durable baseline, and Route10 ownership proof, and is never triggered by incident diagnosis or forecast alone.
- **Reason:** Protects active failover stability and preserves bounded, operator-verifiable behavior on carrier-edge hardware.

## D-05: Controller & Replay Isolation from Edge Daemon
- **Decision:** `crates/cellcore-model` (`#![no_std]`) is the sole shared pure state-machine/model crate between `cellcored`, `cellcore-replay` (host-only), and policy/diagnosis consumers. `crates/cellcore-controller` (SQLite preview) remains a separate workspace member and is **never** added to `crates/cellcored/Cargo.toml`.
- **Reason:** Preserves the static `aarch64-unknown-linux-musl` daemon budget (`<= 12 MiB`, `RssAnon <= 6 MiB`) and guarantees controller loss or removal never affects local gateway recovery.

## D-06: Single-Source Frontend Verdict & Generic Studio Naming
- **Decision:** `src/lib/link-verdict.ts` and `src/lib/use-link-verdict.ts` remain the single verdict authority across Status headline, sidebar capsule, header pill, and dock status line. All frontend identifiers use vendor-neutral naming (`upstream router` / `router reporter`), enforced by `scripts/audit-parity.mjs`.
- **Reason:** Eliminates contradictory status pills across views and upholds UI parity and vendor-neutral packaging rules.

## D-07: Qualification Without Artificial Calendar Wait + Owner Authorization Gate
- **Decision:** Per owner policy (`2026-12-27 19:30 EST` and `ORIGINAL_REQUEST.md` R4), no 30-day calendar wait is required; qualification relies on functional, resource, hardware (`mgateway0` staging before `mgateway1` live-SIM), recovery, and rollback evidence. Explicit owner approval remains mandatory before merging to `main`/`staging`, publishing feeds, official signing via `scripts/release.sh`, tagging, or publishing GitHub Releases.
- **Reason:** Separates engineering verification from release authorization without relaxing any safety or hardware check.

## D-08: Immutable `7.0.0-1` RC Artifact & Two-Commit Evidence Discipline
- **Decision:** Commit the `7.0.0-1` version bump, `scripts/tests/test-v7-release.sh`, and release docs into an immutable RC commit (`52660c3939f0b054a8a2a565fe71dc2d732db488`) on `integ/v7` first, build `/scratch/cellcore-v7/rc/candidate.ipk` from that exact tree + `SOURCE_DATE_EPOCH`, qualify `mgateway0` then `mgateway1` + `N-1` rollback against that exact package, and record the resulting redacted hardware evidence and `manifest.json` digests in a follow-up evidence commit on `integ/v7` without touching `main`, `staging`, or `feed/`.
- **Reason:** Ensures `manifest.json`'s `revision` SHA-1 and `candidate.ipk`'s `packageSha256` match an immutable, signed Git tree 100% while strictly honoring the Owner Authorization Gate.
