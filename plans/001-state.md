# V7-01 | Separate connected from verified

CellCore 7.0 · 27 December 2026 · P0 · Effort/risk: L/Medium · Depends on: 00 for acceptance. Isolated development and synthetic tests may proceed against the frozen v6 revision while hardware evidence is collected. Reconcile baseline changes before integration. No deployment.

## Goal and drift check

Passthrough correctly skips gateway IPv4 probes in dataplane/liveness.rs:464–467. A bearer fallback must not silently become customer verification. Work from a clean approved integration head on branch integ/v7-state. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- Cargo.toml Cargo.lock crates/cellcore-model crates/cellcored/Cargo.toml crates/cellcored/src/dataplane crates/cellcored/src/obs/metrics.rs crates/cellcored/src/state.rs docs/API.md
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, crates/cellcored/src/obs/metrics.rs:889-895:

```text
        p.head("dataplane_wds_connected", "1 when the native QMI WDS session for the IP family is connected.", "gauge");
        p.sample("dataplane_wds_connected", &[("family", "v4")], b(dp.wds_v4_connected));
        p.sample("dataplane_wds_connected", &[("family", "v6")], b(dp.wds_v6_connected));
        p.head("wan_family_usable", "1 when active data-plane liveness probe confirms the IP family is passing traffic.", "gauge");
        p.sample("wan_family_usable", &[("family", "v4")], b(dp.wds_v4_usable.unwrap_or(dp.wds_v4_connected)));
        p.sample("wan_family_usable", &[("family", "v6")], b(dp.wds_v6_usable.unwrap_or(dp.wds_v6_connected)));
        if dp.wds_tx_drops.is_some() || dp.wds_rx_drops.is_some() {
```

## Implementation sequence

1. Create a small pure Rust 2024 cellcore-model crate. Define Observation<T> with origin, observed/estimated/inferred/predicted kind, boot epoch, connection generation, family, vantage, monotonic sample time, validity and optional value. Separate registration, bearer, transport, application and management. No async runtime or device I/O.
2. Tag probes at dispatch and discard replies from older boot, SIM, bearer or mode generations. Disconnect dominates; absent means unverified, expired means stale, unsupported is not failure. Initial TTL: twice the dispatch-time healthy cadence plus timeout. Single missed checks cannot trigger a reset. Treat gateway and downstream views independently.
3. Add fixed-label cellcore_wan_family_evidence and age metrics, one active verdict per family/vantage. Preserve deprecated legacy values through 7.x; correct their HELP and document fallback. No new consumer uses the old gauge. Test all combinations of connected, true, false, None, expired, generation change and late reply.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_01_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_01_
cargo test --locked -p cellcore-model
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

Unknown never promotes to verified; IPv6 success cannot verify downstream IPv4. Old snapshots retain values. Block if evidence cannot be scoped without new polling.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
