# CellCore v7.0 Recovery & Reconciliation Matrix

**Reconciled Branch:** `integ/v7` (from `recovery/v7-461592d` at `fcaf45e` + `origin/integ/v7-local` at `5dae6b7`)  
**Status Taxonomy (`ORIGINAL_REQUEST.md` R1):**
- `Present and verified`
- `Present but incomplete`
- `Present but unverified`
- `Missing and requiring reconstruction`
- `Superseded`
- `Hardware-dependent`

---

## 1. Roadmap Stages (`plans/000-baseline.md` .. `plans/011-qualification.md`)

| Stage | Plan | Status at M0 | Present in Reconciled Tree | Missing / Gap & Target Milestone |
|---|---|---|---|---|
| **V7-00** | `plans/000-baseline.md` | `Present but incomplete` (`Hardware-dependent` for v7 RSS/mux; `Superseded` for historical 10.5 MiB / 400 KiB limits) | `scripts/tests/test-v7-baseline.sh`, `tests/fixtures/v7/manifest.json`, `obs/metrics.rs` `v7_00_*`, `docs/evidence/v7/baseline.md`, `mgateway0-compatibility.md` | M0 re-run on reconciled `integ/v7`; v7 hardware memory/load measurements on `mgateway0`/`mgateway1` (M6). |
| **V7-01** | `plans/001-state.md` | `Present and verified` (`expiresInMs` + gateway transport); `Present but incomplete` (downstream) | `crates/cellcore-model/src/lib.rs`, `dataplane/evidence.rs`, `assurance/mod.rs` (`expiresInMs`), `obs/metrics.rs` (`cellcore_wan_family_evidence*`, legacy HELP), `qmi_loop.rs`/`liveness.rs` hooks | Downstream router reporter wiring (M4), live hardware check (M6). |
| **V7-02** | `plans/002-coordinator.md` | `Present but incomplete` | `crates/cellcored/src/safety/mod.rs` (`#[cfg(test)]` shadow `Gate` only), `session_hold.rs` `LOCK_UN`, `linkwatch.rs` `failback_current` | Production coordinator (`cellcore-model::coordinator`) and all post-17:08 safety/dataplane/trial/Route10 fixes (M2). |
| **V7-03** | `plans/003-assurance.md` | `Present and verified` (gateway assurance, `expiresInMs`, checkpoint reread, test runner); `Hardware-dependent` (runtime scheduler wire-cost bound) | `incidents.rs`, `service_checks.rs` (checkpoint reread), `assurance/{mod,budget,runner,runner/dns,runner/tests}.rs`, `GET /api/v1/assurance` (`expiresInMs`), `GET /api/v1/assurance/incidents`, `tokens.rs` `READ_ALLOW` | Runtime scheduler remains opt-in/test-only until hardware wire-cost bound is proven (M6). |
| **V7-04** | `plans/004-replay.md` | `Missing and requiring reconstruction` | `crates/cellcore-replay/README.md` only | `crates/cellcore-replay` crate (`Cargo.toml`, `src/`), virtual clock, `tests/fixtures/v7/*.jsonl` + `*.golden`, false-verification gate, CI replay step (M3). |
| **V7-05** | `plans/005-capacity.md` | `Missing and requiring reconstruction` | `crates/cellcore-replay/CAPACITY.md` + `docs/API.md` spec only | `cellcore-model::capacity`, `downlinkRate`/`uplinkRate` in `phy_capacity.rs`, `cellcore_wan_observed_counter_bps` in `obs/metrics.rs`, `score` CLI + `capacity-holdout.json` (M3). |
| **V7-06** | `plans/006-diagnosis.md` | `Missing and requiring reconstruction` | `plans/006-diagnosis.md` + `docs/API.md` spec only | `cellcore-model::diagnosis`, `diagnosis` on `incidents::Summary` at open, `diagnose` CLI + `diagnosis.ndjson` (M3), `/api/v1/assurance/incidents` wiring (M4). |
| **V7-07** | `plans/007-policy.md` | `Missing and requiring reconstruction` | `plans/007-policy.md` + `docs/SAFETY.md` spec only | `cellcore-model::policy`, `Observe`/`Recommend`/`Assist`/`Autonomous` (disabled) model + inert shadow evaluation in `ul_shaper.rs` (M4). |
| **V7-08** | `plans/008-router.md` | `Missing and requiring reconstruction` | `plans/008-router.md` + `docs/route10-metrics.md` spec only | `GET /api/v1/assurance/router`, `POST /api/v1/assurance/observations`, `TokenKind::Reporter`, `secroutes.rs` rules, mock router tests (M4). |
| **V7-09** | `plans/009-controller.md` | `Missing and requiring reconstruction` | `plans/009-controller.md` + `docs/controller.md` only | `crates/cellcore-controller` (SQLite schema/migrations, `storage.sh`, 100-device offline simulation, excluded from `cellcored`) (M4). |
| **V7-10** | `plans/010-studio.md` | `Present but incomplete` | `getAssurance`/`getAssuranceIncidents` in `src/lib/api/diagnostics.ts` + `src/pages/vault/AdminAuditPanel.tsx` | `useLinkVerdict` server-evidence integration, Flight Deck assurance card, right-inspector incident timeline, capacity/confidence/policy surfaces, `reviewToken` UI, `v7-assurance.test.mjs`, `tests/v7-assurance.spec.ts` (M5). |
| **V7-11** | `plans/011-qualification.md` | `Missing and requiring reconstruction` (`Hardware-dependent`) | `plans/011-qualification.md` + `docs/evidence/v7/release-manifest.md` | `scripts/tests/test-v7-release.sh`, `mgateway0`/`mgateway1` reports, `7.0.0-1` version prep, release docs, RC bundle (M6). |

---

## 2. Journal Claim-by-Claim Matrix (`docs/evidence/v7/execution.md`)

| Timestamp Window (EST) | Claim / Work Item | Status at M0 | Notes & Reconstruction Milestone |
|---|---|---|---|
| `2026-12-27 16:28–17:08` | V7-00 baseline fixtures & budgets (`test-v7-baseline.sh`, `manifest.json`, `baseline.md`) | `Present and verified` | Verified on `integ/v7` M0 (see `verification.md`). |
| `2026-12-27 16:28–17:08` | V7-01 `cellcore-model`, `dataplane/evidence.rs`, `cellcore_wan_family_evidence*` | `Present and verified` | Present in `fcaf45e` and verified in workspace tests. |
| `2026-12-27 16:28–17:08` | V7-02 shadow `safety/mod.rs` (`#[cfg(test)]`), `session_hold.rs` `LOCK_UN`, `linkwatch.rs` `failback_current` | `Present and verified` (test-only / partial) | Test-only `Gate` and initial helpers present in `fcaf45e`. |
| `2026-12-27 16:28–17:08` | V7-03 `incidents.rs`, `service_checks.rs`, `assurance/{mod,budget,runner}.rs`, `/api/v1/assurance*`, `READ_ALLOW` | `Present and verified` | Verified in M1 including `expiresInMs`, checkpoint reread, and `32/32` `assurance::budget`. |
| `2026-12-27 17:21–17:38` | `mgateway0` read-only compatibility preflight (`mgateway0-compatibility.md`) | `Present and verified` (pre-v7 snapshot; `Hardware-dependent` for v7 re-check) | Re-verify against candidate build in M6. |
| `2026-12-27 17:21–18:45` | Remove fabricated AT/QRTR online defaults; unify strict `QUIMSLOT` parser (`telemetry/` + `radio_tuning.rs`); `validation_tests.rs` explicit `CFUN=1`; SIM marker invalidation & lock order | `Missing and requiring reconstruction` | Reconstruct with regression tests in **M2**. |
| `2026-12-27 17:58–19:29` | Radio trial storage `507`, `dir.sync_all()`, strict trial JSON (`400`), `reviewToken` (`409 trial_changed`), `cleanupOnly`, `recoveryBlocked`, startup journal await, MBN PDC+AutoSel evidence & partial repair, `state::durable_rename` / `lock_directory` scanner fix | `Missing and requiring reconstruction` | Reconstruct with regression tests in **M2**; UI `reviewToken` handling in **M5**. |
| `2026-12-27 19:30` | Release policy: remove 30-day calendar wait; retain functional, resource, hardware, recovery, rollback, and approval gates | `Superseded` (30-day wait superseded by policy) | Confirmed by `ORIGINAL_REQUEST.md` R4 and `decisions.md` D-07. |
| `2026-12-27 19:35–20:55` | `scripts/tests/test-v7-release.sh` (`--self-test` + `--verify-files DIR`, 222+ negative checks) & `rl_tree_clean` fix | `Missing and requiring reconstruction` | Reconstruct in **M6** (with `rl_tree_clean` / release script hardening). |
| `2026-12-27 19:38–20:55` | `crates/cellcore-replay` (`check`, `tests/fixtures/v7/*.jsonl` + `*.golden`, virtual clock, DNS ledger replay, false-verification gate, CI replay step) | `Missing and requiring reconstruction` | Reconstruct in **M3**. |
| `2026-12-27 20:59–21:18` | V7-05 directional rates (`downlinkRate`/`uplinkRate`), `cellcore_wan_observed_counter_bps`, 16-context `CapacityTracker`, `score` CLI + `capacity-holdout.json` + Wilson intervals | `Missing and requiring reconstruction` | Reconstruct in **M3**. |
| `2026-12-27 21:26` | Remove `tokio::time::pause()` on real-socket LinkWatch role tests (`v7_02_role_change_defers_without_cfun_fallback_or_admission`) | `Missing and requiring reconstruction` | Reconstruct in **M2** (with `32x` concurrency check). |
| `2026-12-27 21:26–21:29` | V7-06 `diagnosis.rs` + `diagnose` CLI + `diagnosis.ndjson` + `incidents::Summary` `diagnosis` at open; V7-07 `policy.rs` shadow review | `Missing and requiring reconstruction` | `diagnosis.rs` + CLI in **M3**; `/api/v1/assurance/incidents` + `policy.rs` in **M4**. |
| `2026-12-27 21:34–21:43` | V7-08 router contract (`GET /api/v1/assurance/router`, `POST /api/v1/assurance/observations`, `TokenKind::Reporter`), `expiresInMs`, V7-10 Studio UI (`useLinkVerdict`, Flight Deck card, timeline, `v7-assurance.spec.ts`) | `Present and verified` (`expiresInMs`); `Missing and requiring reconstruction` (V7-08/V7-10) | `expiresInMs` verified in **M1**; router endpoints + token scope in **M4**; Studio UI + Playwright in **M5**. |
| `2026-12-27 21:48–22:24` | V7-03 prepaid ledger checkpoint reread + `32/32` displaced-dir verification; V7-09 `crates/cellcore-controller` SQLite prototype (`migrations/001.sql`, `storage.sh`, 100-device sim) | `Present and verified` (V7-03 reread + `32/32` displaced-dir); `Missing and requiring reconstruction` (V7-09) | Ledger reread + displaced-dir `32/32` verified in **M1**; `cellcore-controller` in **M4**. |
| `2026-12-27 22:04–23:20` | V7-02 LinkWatch nested `maintenance_pause`, single nonblocking writer slot, detached Stage 2/4 workers, policy/IP-scope streak isolation, `AppState`-scoped scheduler locks + boot marker, Route10 `ActionGate` `ActionToken::Drop` + `5s`/`15s`/`20s` IPC budget + `test_route10_reply.py` | `Missing and requiring reconstruction` | Reconstruct in **M2** with `32x` concurrency repeats. |
| `2026-12-27 23:24–2026-12-28 05:55` | V7-02 `qmi_loop` coalesced batches, 11-field `A-B-A` retirement, `StopUnconfirmed` 3s read, hitless restart + single-attempt exit teardown, QRTR service identity + WDS discovery lifetime watch + blocked-send deadline, `multipdn` object-only slices + `slices-firewall.pending`, `secroutes::tests::every_declared_route_follows_the_token_type_rules` scanner fix | `Missing and requiring reconstruction` | Reconstruct in **M2** (with `coordinator.rs` production wiring per `plans/002-coordinator.md` stop condition). |
| `2026-12-28 00:24` | Smaller TLS lease quotes (`assurance/runner.rs`) | `Present and verified` | Verified in **M1** (`runner.rs` + `runner/tests.rs` including isolated netns IPv4/IPv6 cap & impossible-quote rejection). |
| Ongoing | Hardware compatibility (`mgateway0`) and carrier/failover/rollback qualification (`mgateway1`) | `Hardware-dependent` | Execute in **M6** under hardware safety guardrails. |
