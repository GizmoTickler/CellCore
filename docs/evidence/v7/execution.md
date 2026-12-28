# CellCore 7.0 execution journal

## 2026-12-27 17:08 EST | Host checks passed

- Both host jobs below exited 0 and source hashes matched. Final 15 V7-02 tests, eight radio tests and Clippy passed. Full run included both new fake-modem regressions: 27 model + 1,144 daemon passed, 0 failures, 8 ignored. Version and stale-name gates passed. Not production-qualified.
- Only job 49d169c5-1af8-4c67-a0d6-a65e46648439 remains active. Verify its logs and digest before reporting the current binary. Next: trace native reconnect_queue consumers and coalescing, add action-correlated synthetic completion tests covering supersession, worker exit and generation changes. Never interpret queuing or timeout as completion. Do not remove emergency recovery before safe handoff. Preferred SIM now has local lock protection, not yet a full coordinator lease.

## 2026-12-27 17:06 EST | V7-02 reconnect and preferred SIM

- Prior session-lock ARM job exited 0 including strict, eight fixtures. Static stripped 10,908,728 bytes; staged web 422,041. Digest 887555c0d715c868562db00ffb44429c0b9e6bd7ccb0df9a23cc3acab1a16a86. This predates the failback change.
- Reproduced premature reconnect acknowledgement after readback. Test coordinator now requires a separate context-checked reconnect start or explicit confirmation that no reconnect is pending. A cancelled in-flight reconnect must finish before transfer. Twelve standalone tests passed. No activation of this model; native reconnect queue submission still lacks worker acknowledgement.
- Reproduced a SIM-presence query without a lock against a fake modem. Local preferred failback now defers on timeout and revalidates before and after SIM discovery. No change to emergency priority or settings. Changes in safety/mod.rs, telemetry/linkwatch.rs, telemetry/tests.rs and docs/SAFETY.md. Revert only these hunks against the previous local checkpoint. No device qualification.
- Logs /tmp/cc-handoff.9VGkO1: 8f08cf82-ab1f-4138-8256-2d3cdef8da2e (status, full.log; earlier focused check predates the failback change), 00d007ea-9324-4fed-88ca-c0b5a1c1001e (final-status, final-focused, final-lint, final-radio), 49d169c5-1af8-4c67-a0d6-a65e46648439 (arm-status, strict, digest). Verify sources and live-sources, actual exit statuses, and both new telemetry tests. Do not duplicate ongoing jobs.

## 2026-12-27 16:58 EST | Lock regressions cleared locally

- Job 1ca21dae-3a83-4624-b785-538f20f7d16e exited 0. Nine lock/session tests, Clippy, and two consecutive default-concurrency workspace runs passed (each 27 model + 1,139 daemon, 0 failures, 8 ignored). Re-ran ignored isolated dual-stack test on this binary: 1 passed. All five source hashes matched. No test serialization or retries added.
- Still running: 4a7b1dc1-60a3-41a3-8c61-53a4ba326c73. Check /tmp/cc-reprice.4UyLax/arm-status, arm.log, strict.log and digest, never infer completion from a binary. Next independent work: V7-02 review and test the handoff between radio restoration and WDS reconnect on stale context or cancellation before adapting the first live writer. Preserve emergency recovery, no hardware access.

## 2026-12-27 16:53 EST | V7-03 revalidation and inherited locks

- Previous ARM job 246424d0-0e03-4dd6-aaf9-b591a3682098 exited 0 including strict baseline. Before the session check change: static stripped ARM64 10,908,728 bytes, 422,041 staged web bytes, eight fixtures, digest 8e2dc068190f523fcc1ced836cd89907a68771104e6e47d19eab9f889d370a05. Partial local v6 sample analysis recorded in baseline.md, not v7 qualification.
- Reproduced stale-cost DNS send after durable debit in a loopback-only namespace. Runner now checks issuer and cost after storage and at completion. Focused 16 passed, isolated dual-stack tests twice passed, Clippy passed. Full workspace then failed twice within one run: budget reopen WouldBlock and session holder exclusive acquisition failed. Job 06cb6668-7b18-455f-8fe8-ab011e6df1e9 exited 101.
- Reproduced shared and exclusive lock retention using duplicated descriptors. Explicitly unlock the directory on journal drop and the session probe on a successful shared lock. Added ownership regression tests. Session check is a production change, so prior ARM result is not final. No live operations.
- Jobs in /tmp/cc-reprice.4UyLax: 1ca21dae-3a83-4624-b785-538f20f7d16e (locks-status, locks, clippy, full1 and full2); 4a7b1dc1-60a3-41a3-8c61-53a4ba326c73 (arm-status, arm, strict, digest). Verify lock-sources and sources. Do not duplicate jobs. On recurring failures isolate the affected path and preserve both logs. Reversal: compare only the changed hunks against /tmp/cellcore-scheduled.pJxqrp/delta.index; do not replace the dirty tree.

## 2026-12-27 16:41 EST | Scheduled dispatch verified locally

- Job 45ad6d9e-955e-40e2-a17f-251fdd03ac1a exited 0. Verified all three source hashes. Focused daemon 15 passed; separately ran the ignored dual-stack integration twice, one pass each. Both included scheduled DNS, cancellation after receipt and denial after durable reopen. Workspace Clippy passed. Workspace: 27 model + 1,136 daemon passed, 0 failed, 8 ignored by default. This is a test-only result, not a live wire budget.
- Local delta /tmp/cellcore-scheduled.pJxqrp/dispatch.patch SHA256 1420666caca919d680c1518ea112e9d4dc9e4b68c4e9a166d6c03e3f146d2988 applies to the e286bb95 checkpoint in a temporary index and matched the tree before this journal entry. No real index edits. Preserve the current tree.
- Next: inspect the existing ARM job below without duplicating it. Continue the closed-issuer, changed-cost and asynchronous revalidation tests while that build runs. No approval needed for the isolated harness.

## 2026-12-27 16:36 EST | V7-03 dispatch contract

- Baseline d93e00d plus cumulative checkpoint e286bb95: workspace Clippy exited 0; workspace 27 model and 1,135 daemon tests passed, 8 ignored, 0 failures. New V7-02 admission test confirmed. ARM64 and strict baseline job 246424d0-0e03-4dd6-aaf9-b591a3682098 in /tmp/tmp.d4ly2FmmH8 remains independent of the test-only edits. Verify its actual status and digest.
- Linux test adapter only: added scheduled dispatch to assurance/runner.rs and runner/tests.rs, documented in docs/API.md. Initial contract failed as expected (missing scheduled and WirePermit, exit 101). Enforce exact profile, generation and quoted cost; stop on issuer loss or revocation. Cancellation after a query must forfeit prepaid credit on journal reopen. Never treat the simulated reservation as network enforcement. No live probes or production changes.
- Current job 45ad6d9e-955e-40e2-a17f-251fdd03ac1a in /tmp/cellcore-scheduled.pJxqrp: inspect status, focused, iso1, iso2, lint, workspace logs, and verify sha256sum -c on sources from repository root. Do not launch duplicate builds. Check counts alongside exit codes. Reversal: remove only this dispatch slice using the prior checkpoint for comparison, preserving later edits.
- Next: test closed issuer and cost mismatch before I/O, revalidate profile changes during durable reservation, and audit the gap between simulated authorization and enforceable device wire limits. Retain the test-only boundary. No new GA evidence.

## 2026-12-27 16:33 EST | Active development

- The existing continuation resumes every 15 minutes from 16:45 EST. Do not wait for ticks or duplicate active jobs. Work independently during builds. Back off only when qualification alone remains (30 minutes hardware, two hours soak).
- Job 246424d0-0e03-4dd6-aaf9-b591a3682098: focused 20 model + 14 daemon passed, 28 HTTP passed, ignored dual-stack round trip separately passed in isolation. Workspace Clippy started. Check /tmp/tmp.d4ly2FmmH8/status and logs for subsequent stages. The prior attached 35-file checkpoint is e286bb9527ce086e3d6fec90394739cdf3f7ca38d09203020356f757fdb521fd; do not reapply.

## 2026-12-27 16:29 EST | Concurrent V7-02 check

- Reproduced admission-only false completion in the test gate. Corrected the terminal matrix in crates/cellcored/src/safety/mod.rs (SHA256 d687972c2db7f8c191227325fe9e934f767fb3db837657d7f0f5584dc54c99da). Updated docs/SAFETY.md and the board. No production writer changed. Reversal: restore only this gate and the corresponding documentation hunk from the prior checkpoint.
- Nine standalone gate tests passed using pinned rustc --edition 2024 --test. The timeout case now rejects false restoration and requires cancellation before the first write. Verify that the workspace log also exercises v7_02_admission_alone_cannot_prove_recovery.
- Intermediate test binary passed the ignored service round trip using only lo in a fresh user/network namespace with documentation addresses. Repeat on final binary. Final verification job below is authoritative; check all source hashes and exit statuses.

## 2026-12-27 16:28 EST | Local integration, not a release

- Owner: integ/v7-local on omarchy1 at d93e00dd1cd802fde1f46a32c360ab95d562bb5d plus dirty integration tree. Do not reapply old patches. Prior cumulative patch SHA256 410a691eff75e5a97b363e053115e175c9ac6b2e27723c918b268728de631a39. No commits or live changes. To undo this slice, restore only the two source files from that checkpoint after checking for intervening edits.
- Standing order: keep going until a decision is genuinely the user's. Local engineering only. Check for newer instructions, overlapping jobs, worktree changes and approvals. Never infer success from a cache. Pause only the blocked path. No gateway access, live traffic, staging, signing, commits, pushes or release authority here.
- Prior build only: static stripped ARM64 10,908,728 bytes (+26,176 vs anchor, 1,674,184 spare), staged web 422,041 (233,319 spare). Hardware RssAnon, live SIM qualification and 30-day release-equivalent soak not established.
- V7-03: reproduced false verification on a stale ticket after reopening a ledger and on an incomplete multi-answer DNS reply. Process-local non-reused ticket numbers now protect the current lease. Count and parse every direct A/AAAA answer; unsupported authority/additional sections are unknown. Added inert 16-profile round-robin proposals with one global interval, no catch-up, fail-closed replacement and path/cost checks. No new runtime traffic. All 27 model tests, model Clippy, version and stale-name checks passed.
- Changed crates/cellcore-model/src/service_checks.rs and crates/cellcored/src/assurance/runner/dns.rs. Current verification job 246424d0-0e03-4dd6-aaf9-b591a3682098 logs /tmp/tmp.d4ly2FmmH8: inspect status, individual logs, sources and digest before claiming success. Earlier intermediate job af7c8c6b-57ba-4611-9079-00512b4ce3ac is not final evidence.
- Next: verify focused counts, HTTP, isolated dual-stack round trip, workspace lint/tests, ARM and strict baseline. Then bind scheduling proposals to exact current approval, generation, and enforced wire reservation in the isolated runner. Test revocation, unknown bounds and cancellation before any runtime activation. Do not treat a caller-supplied number or socket bytes as proof of total wire cost. V7-02 live writer migration and V7-00 hardware acceptance remain open. Follow ../CellCore/plans/README.md for all further gates.
