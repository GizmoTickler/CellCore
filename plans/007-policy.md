# V7-07 | Prove policy safety in shadow mode

CellCore 7.0 · 27 December 2026 · P0 · Effort/risk: L/High · Depends on: 02, 06. Proposed changes, not completed work.

## Goal and drift check

New intelligence should be observable before it is allowed to change a working connection. Preserve existing opt-in shaping and LinkWatch behavior. Work from a clean approved integration head on branch integ/v7-policy. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- crates/cellcore-model crates/cellcore-replay crates/cellcored/src/safety crates/cellcored/src/assurance crates/cellcored/src/dataplane/ul_shaper.rs crates/cellcored/src/obs/failover.rs tests/fixtures/v7 docs/SAFETY.md docs/evidence/v7
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, crates/cellcored/src/dataplane/ul_shaper.rs:1-8:

```text
//! Pure-Rust `AF_NETLINK` PHY-coupled adaptive Uplink Smart Queue (`cake` -> `tbf` + `fq_codel`).
//!
//! Zero `/sbin/tc` executions: all qdisc attach, rate update, stats inspection, and
//! detach operations speak binary `NETLINK_ROUTE` (`RTM_NEWQDISC` / `RTM_DELQDISC` /
//! `RTM_GETQDISC`) directly to the Linux kernel.
//!
//! Opt-in non-disruptive default: `mode = "off"` so upgrading production routers
//! never double-shapes upstream gateways or disrupts active bearers.
```

## Implementation sequence

1. Add per-action Observe, Recommend, Assist and Autonomous policy states. Default new recommendations to no writes. Emit action ID, evidence, policy revision, expiry, resource owner and denial reason. Reject pending trials, active production role, stale generations, unknown ownership and emergency work. Shadow never acquires a writer.
2. Only consider local uplink shaping with a working preexisting shaper, explicit sole ownership, operator consent and known restoration rate. Limit a trial to 10% reduction, one per 30 minutes, three/day. Save the baseline durably. Restore on role/ownership loss, restart, expiry, cancellation or service regression. Keep disabled before router ownership is proven in 08.
3. Compare paired windows under comparable demand. Require at least 20% lower p95 loaded latency, at most 10% lower goodput and no lost reachability; otherwise restore. Test every crash boundary, duplicate proposal, flap and cooldown using the inert sink first. Separate authorization required for assisted trials.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_07_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_07_
cargo run --locked -p cellcore-replay -- check tests/fixtures/v7
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

Zero shadow effects and exact restoration on every rejected trial. No autonomous SIM, MBN, reset, cell lock, firewall or route changes. Leave autonomous shaping disabled in 7.0; do not infer benefit from replay.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
