# CellCore v7.0 Verification Tracker (M0–M6)

## 1. Host Environment & Tooling Inventory (2027-01-01)

| Tool / Target | Observed Version / Availability | Notes |
|---|---|---|
| Rust toolchain (`rustc` / `cargo`) | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` | Targets `x86_64-unknown-linux-gnu` + `aarch64-unknown-linux-musl` |
| C/LLVM cross-toolchain | `clang version 22.1.8`, `llvm-ar` (`v26.14.0` LLVM) | Used for static `aarch64-unknown-linux-musl` + `ring` |
| Node / npm / Python | `node v24.x` / `npm 11.21.3` / `Python 3.14.11` | `npm ci` installs `@playwright/test` + `@axe-core/playwright` |
| Browser binary | `/usr/sbin/chromium-browser` present | `/usr/bin/chromium` absent; pass `CHROMIUM=/usr/sbin/chromium-browser` for Playwright |
| Bundled `usign` | `scripts/feed/usign_x64` (SHA-256 verified by `release-lib.sh`) | System `usign` not installed globally |
| Missing globally on host | `cargo-deny`, `shellcheck`, `sqlite3` | Executed via ephemeral `gcp-burst` Debian 13 Spot VMs (`cargo-deny 0.19.0`, `ShellCheck 0.10.0`, `sqlite3 3.46.1`) in M6 |
| Build workspace | `/scratch/cellcore-v7/integ-v7` (`CARGO_TARGET_DIR=/scratch/cellcore-v7/target`) | `1.2 TiB` free on `/scratch` |

---

## 2. M0 Verification Log (`integ/v7` Reconciled Baseline, Version `6.2.1-1`)

| Check Command | Result | Key Metrics / Output |
|---|---|---|
| `bash scripts/tests/test-v7-baseline.sh --limits` | PASS (`0`) | `daemon`: accepted `12,582,912`, rejected `12,582,913`; `web`: accepted `655,360`, rejected `655,361` |
| `bash scripts/tests/test-v7-baseline.sh --fixtures` | PASS (`0`) | `v7 baseline: 8 fixtures validated` |
| `scripts/ci/check-shell.sh` | PASS (`0`) | `13` bash, `7` sh scripts syntax-checked (`shellcheck` not installed on host) |
| `scripts/ci/check-versions.sh` | PASS (`0`) | `versions agree: 6.2.1-1`, feed & `README.md` hash match |
| `scripts/ci/check-stale-names.sh` | PASS (`0`) | `13 allowlisted files, nothing new` |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS (`0`) | Zero warnings (`cellcore-model` + `cellcored`) |
| `cargo test --workspace --locked` | PASS (`0`) | `27` `cellcore-model` + `1,144` `cellcored` = `1,171` passed, `0` failed, `8` existing ignores |
| `cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored` | PASS (`0`) | Static stripped ELF64 AArch64 (`10,909,896` bytes, SHA-256 `10a0ed199abd1ccbce7432ed2c7debf58536868c7de06b809464a3cd24991bd6`) |
| `bash scripts/tests/test-v7-baseline.sh --daemon` | PASS (`0`) | `10,909,896 <= 12,582,912` (`1,673,016` B headroom), static ARM64 ELF verified |
| `npm ci && npm audit --omit=dev --audit-level=high` | PASS (`0`) | `0` vulnerabilities |
| `npm test` | PASS (`0`) | `93/93` frontend tests + `audit-parity OK` (`199` tuples, `203` exports, `202` files `<= 500 LOC`) |
| `npm run build && bash scripts/tests/test-v7-baseline.sh --web` | PASS (`0`) | Staged `/www`: `422,041` bytes (`<= 655,360`, `233,319` B headroom), zero `.map` files |
| `bash scripts/tests/test-v7-baseline.sh --strict` | PASS (`0`) | Full `--daemon` + `--web` combined gate passed |
| `cargo build --locked -p cellcored && CELLCORE_BIN=... scripts/tests/test-ssh.sh` | PASS (`0`) | `SSH tests passed` (`dropbear` client check skipped: not installed) |
| `python3 scripts/tests/test_feed_tools.py` | PASS (`0`) | `9/9` passed |
| `bash scripts/tests/test-release.sh` | PASS (`0`) | `93/93` passed |
| `bash scripts/tests/test-install.sh` | PASS (`0`) | `92/92` passed |
| `bash scripts/tests/test-flash-and-bootstrap.sh` | PASS (`0`) | `56/56` passed |
| `cargo deny check advisories licenses bans sources` | PENDING (`gcp-burst`/CI) | `cargo-deny` not installed globally on host |
| `sqlite3` controller check / `cellcore-replay` / Playwright / `test-v7-release.sh` | PENDING (M3–M6) | Stage-gated for M3–M6 |

---

## 2.1 M1 Verification Log (`integ/v7` Assurance Hardening, Version `6.2.1-1`)

| Check Command | Result | Key Metrics / Output |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS (`0`) | Zero warnings |
| `cargo test --workspace --locked v7_01_` | PASS (`0`) | `7` `cellcore-model` + `8` `cellcored` = `15` passed, `0` failed |
| `cargo test --workspace --locked v7_03_` | PASS (`0`) | `21` `cellcore-model` + `20` `cellcored` = `41` passed, `0` failed, `1` ignored (netns) |
| `v7_03_isolated_service_round_trip` (`unshare --user --map-root-user --net`) | PASS (`0`) | `1` passed (`0.37s`), IPv4/IPv6 DNS/TCP/TLS/HTTPS + smaller TLS lease |
| `cargo test --workspace --locked http::contract_tests::` | PASS (`0`) | `28` passed, `0` failed |
| `for i in $(seq 1 32); do cargo test --workspace --locked assurance::budget; done` | PASS (`0`) | `32/32` repeated runs passed (displaced-directory & tamper resistance) |
| `cargo test --workspace --locked` | PASS (`0`) | `28` `cellcore-model` + `1,149` `cellcored` = `1,177` passed, `0` failed, `8` existing ignores |
| `cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored` | PASS (`0`) | Static stripped ELF64 AArch64 (`10,910,344` bytes, SHA-256 `c400ca66c5b2231948d4aefa09e9beec661ab90848a1ce7520cfa0468193c585`) |
| `bash scripts/tests/test-v7-baseline.sh --daemon` | PASS (`0`) | `10,910,344 <= 12,582,912` (`1,672,568` B headroom), static ARM64 ELF verified |
| `npm test` | PASS (`0`) | `93/93` frontend tests + `audit-parity OK` (`199` tuples, `203` exports, `202` files `<= 500 LOC`) |
| `scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh` | PASS (`0`) | `versions agree: 6.2.1-1`, `13 allowlisted files, nothing new` |

---

## 2.2 M2+M3 Integration Verification Log (`integ/v7`, Version `6.2.1-1`)

| Check Command | Result | Key Metrics / Output |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS (`0`) | Zero warnings (`cellcore-model` `#![no_std]` + `cellcore-replay` + `cellcored`) |
| `cargo test --locked -p cellcore-model` | PASS (`0`) | `39` passed, `0` failed (`coordinator` wired in `lib.rs`) |
| `cargo test --workspace --locked` | PASS (`0`) | `39` `cellcore-model` + `6` `cellcore-replay` unit + `4` `replay_suite` + `1,170` `cellcored` = `1,219` passed, `0` failed, `8` existing ignores |
| `CELLCORE_BIN=... python3 scripts/tests/test_route10_reply.py` | PASS (`0`) | `test_route10_reply: PASS` (all 3 scenarios passed) |
| `cargo run --locked -p cellcore-replay -- check tests/fixtures/v7` | PASS (`0`) | Ran twice, byte-identical (`checked 9 deterministic trace pairs`) |
| `cargo run --locked -p cellcore-replay -- score tests/fixtures/v7/capacity-holdout.json` | PASS (`0`) | `promotionAllowed: false`, down `precision: 1.0, recall: 1.0`, up `precision: 1.0, recall: 1.0` |
| `cargo run --locked -p cellcore-replay -- diagnose tests/fixtures/v7/diagnosis.ndjson` | PASS (`0`) | `total: 15, eligible: 9, top1Eligible: 9, top3Eligible: 9, top3Accuracy: 1.0, abstentions: 6` |
| `cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored` | PASS (`0`) | Static stripped ELF64 AArch64 (`11,003,352` bytes, SHA-256 `09e9e2f1e254892b4d43144553241a7735a08a906312f270b0ba86061df699b0`) |
| `npm test && npm run build && bash scripts/tests/test-v7-baseline.sh --strict` | PASS (`0`) | `93/93` frontend tests, `audit-parity OK` (`199` tuples), `cellcored: 11003352 bytes`, `staged /www: 422041 bytes` |
| `scripts/ci/check-shell.sh && scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh` | PASS (`0`) | `13` bash + `7` sh syntax OK, `versions agree: 6.2.1-1`, `13 allowlisted files, nothing new` |

---

## 2.3 M4 Verification Log (`integ/v7`, `V7-07`, `V7-08`, `V7-09`, Version `6.2.1-1`)

| Check Command | Result | Key Metrics / Output |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS (`0`) | Zero warnings (`cellcore-model` `#![no_std]` + `cellcore-replay` + `cellcore-controller` + `cellcored`) |
| `cargo test --workspace --locked v7_07_` | PASS (`0`) | `3` `cellcore-model` + `1` `cellcored` = `4` passed, `0` failed |
| `cargo test --workspace --locked v7_08_` | PASS (`0`) | `3` `cellcored` passed, `0` failed |
| `cargo test --workspace --locked v7_09_` | PASS (`0`) | `3` `cellcore-controller` passed, `0` failed |
| `cargo test --workspace --locked http::contract_tests::` | PASS (`0`) | `29` passed, `0` failed |
| `cargo test --workspace --locked every_declared_route_follows_the_token_type_rules` | PASS (`0`) | `1` passed, `0` failed (`Read`/`Rw` receive `403` on `POST /api/v1/assurance/observations`; `Reporter` scoped to router endpoints only) |
| `cargo test --locked -p cellcore-controller` | PASS (`0`) | `3` passed, `0` failed |
| `cargo test --workspace --locked` | PASS (`0`) | `3` `cellcore-controller` + `42` `cellcore-model` + `6` `cellcore-replay` unit + `4` `replay_suite` + `1,175` `cellcored` = `1,230` passed, `0` failed, `8` existing ignores |
| `cargo tree --locked -p cellcored` | PASS (`0`) | Confirmed zero `cellcore-controller` or `sqlite` dependencies in `cellcored` |
| `cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored` | PASS (`0`) | Static stripped ELF64 AArch64 (`11,037,944` bytes, SHA-256 `034802f7b781995da8170985b2f381a1e68dd25f5d5459e64a1a146c3cda49a7`) |
| `npm test && npm run build && bash scripts/tests/test-v7-baseline.sh --strict` | PASS (`0`) | `93/93` frontend tests, `audit-parity OK` (`198` tuples, `204` exports, `202` files `<= 500 LOC`), `cellcored: 11037944 bytes`, `staged /www: 422141 bytes` |
| `scripts/ci/check-shell.sh && scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh` | PASS (`0`) | `13` bash + `7` sh syntax OK, `versions agree: 6.2.1-1`, `13 allowlisted files, nothing new` |
| `bash crates/cellcore-controller/tests/storage.sh` | PENDING (`sqlite3` absent on host) | Syntax verified (`bash -n` exit `0`); live `sqlite3` CLI run queued for CI / `gcp-burst` |

---

## 2.4 M2 Safety Review Remediation Log (`integ/v7`, `V7-02`, Version `6.2.1-1`)

| Check Command | Result | Key Metrics / Output |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS (`0`) | Zero warnings (`cellcore-model` `#![no_std]` + `cellcore-replay` + `cellcore-controller` + `cellcored`) |
| `cargo test --workspace --locked v7_02_` | PASS (`0`) | `1` `cellcore-model` + `38` `cellcored` = `39` passed, `0` failed |
| `for i in $(seq 1 32); do cargo test --workspace --locked v7_02_stage4_; done` | PASS (`0`) | `32/32` passed (`run_stage4_dual_sim_failover` + `tick_preferred_sim_failback` + `Unconfirmed`/`Rejected`) |
| `for i in $(seq 1 32); do cargo test --workspace --locked v7_02_stage2_cfun_failure_releases_coordinator_and_maintenance_pause; done` | PASS (`0`) | `32/32` passed (releases `Terminal::Failed`, `active_owner().is_none()`, `is_maintenance_pause_active == false`) |
| `cargo test --workspace --locked` | PASS (`0`) | `3` `cellcore-controller` + `42` `cellcore-model` + `6` `cellcore-replay` unit + `4` `replay_suite` + `1,181` `cellcored` = `1,236` passed, `0` failed, `8` existing ignores |
| `cargo build --locked -p cellcored && CELLCORE_BIN=... python3 scripts/tests/test_route10_reply.py` | PASS (`0`) | `test_route10_reply: PASS` |
| `cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored` | PASS (`0`) | Static stripped ELF64 AArch64 (`11,039,864` bytes, SHA-256 `a0dfbfd2499caf27e91bcb050f5bb4b9f00b02012b177773a4d41cdadae170f0`) |
| `scripts/ci/check-shell.sh && scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh` | PASS (`0`) | `13` bash + `7` sh syntax OK, `versions agree: 6.2.1-1`, `13 allowlisted files, nothing new` |

---

## 2.5 M5 Integration & Full Host Verification Log (`integ/v7`, `V7-10`, Version `6.2.1-1`, includes `4275c364`)

| Check Command | Result | Key Metrics / Output |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS (`0`) | Zero warnings (`cellcore-model` + `cellcore-replay` + `cellcore-controller` + `cellcored`) |
| `cargo test --workspace --locked` | PASS (`0`) | `3` `cellcore-controller` + `42` `cellcore-model` + `6` `cellcore-replay` unit + `4` `replay_suite` + `1,181` `cellcored` = `1,236` passed, `0` failed, `8` existing ignores |
| `cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored` | PASS (`0`) | Static stripped ELF64 AArch64 (`11,039,864` bytes, SHA-256 `a0dfbfd2499caf27e91bcb050f5bb4b9f00b02012b177773a4d41cdadae170f0`) |
| `npm ci && npm audit --omit=dev --audit-level=high` | PASS (`0`) | `0` vulnerabilities |
| `npm test` | PASS (`0`) | `103/103` unit tests + `audit-parity OK` (`198` tuples, `204` exports, `204` reachable `src/` files `<= 500 LOC`, `0` orphans, `0` modals, `0` `--qm-*/.qm-*`) |
| `node --test scripts/tests/test-v7-revert-store.mjs scripts/tests/test-v7-trial-fixture.mjs` | PASS (`0`) | `6/6` passed |
| `npm run build && bash scripts/tests/test-v7-baseline.sh --strict` | PASS (`0`) | `cellcored: 11,039,864` bytes (`<= 12,582,912`), staged `/www`: `429,822` bytes (`<= 655,360`, `225,538` B headroom, zero `.map`), `8/8` fixtures |
| `CHROMIUM=/usr/sbin/chromium-browser npx --no-install playwright test tests/v7-assurance.spec.ts tests/console-dock.spec.ts` | PASS (`0`) | `20` passed (`44.1s`) |
| `cargo run --locked -p cellcore-replay -- check tests/fixtures/v7` | PASS (`0`) | `checked 9 deterministic trace pairs` |
| `cargo run --locked -p cellcore-replay -- score tests/fixtures/v7/capacity-holdout.json` | PASS (`0`) | `promotionAllowed: false`, down `precision: 1.0, recall: 1.0`, up `precision: 1.0, recall: 1.0` |
| `cargo run --locked -p cellcore-replay -- diagnose tests/fixtures/v7/diagnosis.ndjson` | PASS (`0`) | `total: 15, eligible: 9, top1Eligible: 9, top3Eligible: 9, top3Accuracy: 1.0, abstentions: 6` |
| `scripts/ci/check-shell.sh && scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh` | PASS (`0`) | `13` bash + `7` sh syntax OK, `versions agree: 6.2.1-1`, `13 allowlisted files, nothing new` |

## 2.6 M6 Qualification & `7.0.0-1` RC Verification Log (`integ/v7`, RC `ec786b9f`, Version `7.0.0-1`)

| Check Command | Result | Key Metrics / Output |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS (`0`) | Zero warnings (`cellcored` `7.0.0`) |
| `cargo test --workspace --locked` | PASS (`0`) | `3` `cellcore-controller` + `42` `cellcore-model` + `6` `cellcore-replay` unit + `4` `replay_suite` + `1,186` `cellcored` = `1,241` passed, `0` failed, `8` existing ignores |
| `cargo deny --locked check advisories licenses bans sources` (`gcp-burst`, `cargo-deny 0.19.0`, `rustc 1.100.1`) | PASS (`0`) | `advisories ok, bans ok, licenses ok, sources ok` |
| `scripts/ci/check-shell.sh` (`gcp-burst`, `ShellCheck 0.10.0` + local syntax) | PASS (`0`) | `14` bash + `7` sh scripts syntax & `shellcheck --severity=error` clean |
| `bash crates/cellcore-controller/tests/storage.sh` (`gcp-burst`, `sqlite3 3.46.1`) | PASS (`0`) | `cellcore-controller storage.sh: PASS` |
| `cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored` | PASS (`0`) | `11,052,344` bytes (`<= 12,582,912`, `1,530,568` B headroom), SHA-256 `82615aa1a57fcae815a6faa3cfe762f24a9304e395217dfac0bcfe0b41b1c07b`, `CELLCORE_PKG_VERSION=7.0.0` |
| `npm ci && npm audit --omit=dev --audit-level=high && npm test && npm run build` | PASS (`0`) | `0` vulns, `103/103` unit tests, `audit-parity OK` (`198` tuples, `204` exports, `204` files `<= 500 LOC`), staged `/www` `429,789` bytes (`<= 655,360`, zero `.map`) |
| `bash scripts/tests/test-v7-baseline.sh --strict` | PASS (`0`) | Combined `cellcored` + `/www` + `8/8` fixtures pass |
| `cargo build --locked -p cellcored` + `test-ssh.sh` + `test_route10_reply.py` | PASS (`0`) | `SSH tests passed`, `test_route10_reply: PASS` |
| `test_feed_tools.py` + `test-release.sh` + `test-install.sh` + `test-flash-and-bootstrap.sh` | PASS (`0`) | `9/9`, `93/93`, `92/92`, `56/56` |
| `cellcore-replay` `check` / `score` / `diagnose` | PASS (`0`) | `9` trace pairs, `promotionAllowed: false`, `top3Accuracy: 1.0` |
| `CHROMIUM=/usr/sbin/chromium-browser npx --no-install playwright test tests/v7-assurance.spec.ts tests/console-dock.spec.ts` | PASS (`0`) | `20` passed (`42.7s`) |
| `scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh` | PASS (`0`) | `versions agree: 7.0.0-1`, `13 allowlisted files, nothing new` |
| `candidate.ipk` staging (`/scratch/cellcore-v7/rc/candidate.ipk`) | PASS (`0`) | `5,782,369` bytes, SHA-256 `0056bbdd4a5c580a291188f078fde19468a2b2592e6de755ee3a47f855c1e8b9` |
| `mgateway0` (`192.168.228.1`) staging & `N-1` rollback | PASS (`0`) | `7.0.0` verified (`pid=13634`), TLSv1.3, `401`/`200`, `50` `.br` / `0` `.map`, `25` CLI keys (`0` extra AT), `no_bearer` inactive-plan, `RssAnon` max `3,836 KiB`, `a600000.dwc3` + `adbd` intact, rolled back to `6.2.1-1` (`ok=1`) |
| `mgateway1` (`192.168.224.1`) live-SIM, reporter, restart trial, Route10 & `N-1` rollback | PASS (`0`) | `7.0.0` `wan_up=1` (`rmnet_data1`, NR5G-SA `n41`), `downstream v4/v6=verified` via ephemeral `Reporter` (revoked `401`), `pendingTrialRestart` preserved & cancelled via `reviewToken`, Route10 `mwan3` `wan` online (`cake=true`), `RssAnon` max `3,996 KiB`, `a600000.dwc3` + `adbd` intact, rolled back to `6.2.1-1` (`wan_up=1`) |
| `bash scripts/tests/test-v7-release.sh --self-test` & `--verify-files /scratch/cellcore-v7/rc` | PASS (`0`) | `410` self-test cases passed; `manifest.json` + `candidate.ipk` + 4 `.report` files verified |

---

## 3. Milestone Sign-Off Tracker

| Milestone | Scope | Status | Verification Summary |
|---|---|---|---|
| **M0** | Branch Reconciliation & Baseline Verification (`V7-00`) | PASS (host gates) | Reconciled `fcaf45e` + `5dae6b7` into `integ/v7`; all host Rust/JS/CI/baseline checks passed at `6.2.1-1`. |
| **M1** | Service State & Assurance Hardening (`V7-01`, `V7-03`) | PASS (host gates) | `expiresInMs`, prepaid checkpoint reread, displaced-dir `FileJournal` verify, smaller TLS lease bounds; `1,177` Rust + `93` JS + `32/32` budget + musl `10,910,344` B. |
| **M2** | Production Recovery Coordinator & Safety (`V7-02`) | PASS (host gates) | Merged `wip/v7-m2-coordinator` + cold-start safety remediation (`Terminal::Failed`, Stage 4 generation ordering, `ipc`/`profiles`/`linkwatch` lease enforcement); `39` `v7_02_` + `32/32` Stage 2/4 stress + `1,236` workspace + `test_route10_reply.py` PASS + musl `11,039,864` B. |
| **M3** | Deterministic Replay, Capacity & Diagnosis (`V7-04..06`) | PASS (host gates) | Merged `wip/v7-m3-replay`; `39` `cellcore-model` + `10` `cellcore-replay`; `check` (9 pairs byte-identical), `score`, `diagnose` (`top3Accuracy: 1.0`) PASS. |
| **M4** | Shadow Policy, Route10 & Controller (`V7-07..09`) | PASS (host + `sqlite3` gates) | `policy.rs` + `ul_shaper.rs` shadow evaluation, `TokenKind::Reporter` + router endpoints, `diagnosis` in incidents, `cellcore-controller` (`1,230` Rust + `93` JS + musl `11,037,944` B + `storage.sh` `sqlite3 3.46.1` PASS). |
| **M5** | Orbital Glass Studio UI & Playwright (`V7-10`) | PASS (host gates) | Merged `wip/v7-m5-studio` on `4275c364`; `103` Node + `6` script + `20` Playwright/Axe tests + `audit-parity OK` (`204` files `<= 500 LOC`); staged `/www` `429,822` B + musl `11,039,864` B. |
| **M6** | Hardware Qualification & `7.0.0-1` RC (`V7-11`) | PASS (RC qualified; awaiting owner release authorization) | RC commit `ec786b9f` (`7.0.0-1`), all host (`1,241` Rust) + `gcp-burst` CI gates (`cargo-deny`, `shellcheck`, `sqlite3`) passed, `mgateway0` + `mgateway1` + `N-1` rollback qualified, `test-v7-release.sh --self-test` (`410/410`) & `--verify-files /scratch/cellcore-v7/rc` PASS. |
