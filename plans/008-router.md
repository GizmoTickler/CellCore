# V7-08 | Verify the customer path with Route10

CellCore 7.0 · 27 December 2026 · P1 · Effort/risk: L/High · Depends on: 03, 07. Proposed changes, not completed work.

## Goal and drift check

The downstream router owns IPv4 in passthrough. Successful fiber traffic or a modem IPv6 probe cannot prove that cellular IPv4 is working. Work from a clean approved integration head on branch integ/v7-router. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- crates/cellcored/src/obs crates/cellcored/src/tokens.rs crates/cellcored/src/ipc.rs crates/cellcored/src/http_tests.rs crates/cellcore-model tests/fixtures/v7 docs/route10-metrics.md docs/API_TOKENS.md
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, crates/cellcored/src/obs/api.rs:38-43:

```text
        .route("/api/v1/failover", get(get_failover))
        .route("/api/v1/failover/config", post(post_failover_config))
        .route("/api/v1/failover/role", post(post_failover_role))
        .route("/api/v1/failover/recovery", post(post_failover_recovery))
        .route("/api/v1/network/data-usage/cycle", get(get_cycle))
        .route("/api/v1/network/data-usage/alerts", post(post_usage_alerts))
```

## Implementation sequence

1. Specify GET /api/v1/assurance/router and POST /api/v1/assurance/observations. Include session generation, sequence, family, cellular path, vantage, evidence age, TTL and shaping owner. Cap TTL at 180 seconds with 60-second refresh, subtract source age using local monotonic receipt time. Never accept arbitrary probe URLs or commands.
2. Add a narrow paired reporter permission with no recovery rights. Existing tokens gain no new mutations. Reject stale generations, duplicates, out-of-order reports, conflicting sources and expired observations. Preserve role TTL, fallback heuristic, router emergency authority and legacy status order.
3. Build a mock router and test fiber healthy plus failed cellular IPv4, reconnect, missing reports and legacy mode. On reporter loss mark evidence stale and disable trials, not routing. Document operator rollback to v6 integration. A real upstream adapter is a separately approved change outside this repository.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_08_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_08_
# The file http_tests.rs is mounted as http::contract_tests.
http_log=$(mktemp)
cargo test --locked -p cellcored http::contract_tests:: | tee "$http_log"
grep -Fq 'test http::contract_tests::v7_03_assurance_reads_are_protected_and_cached ... ok' "$http_log"
rm -f "$http_log"
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

Only fresh, correctly bound router evidence verifies client IPv4. Wrong WAN, expired report or ambiguous ownership fails closed. All existing router forms and suffixes round-trip.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
