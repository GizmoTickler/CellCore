# V7-09 | Ship a read-only fleet preview separately

CellCore 7.0 · 27 December 2026 · P1 · Effort/risk: L/Medium · Depends on: 01, 02, 03. Proposed changes, not completed work.

## Goal and drift check

The modem must remain operational without a controller. Move retention and cross-site correlation off-device while keeping the preview independently removable. Work from a clean approved integration head on branch integ/v7-controller. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- Cargo.toml Cargo.lock crates/cellcore-model crates/cellcore-controller crates/cellcored/Cargo.toml crates/cellcored/src/obs crates/cellcored/src/tokens.rs crates/cellcored/src/http_tests.rs docs/controller.md PRIVACY.md
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, Cargo.toml:1-10:

```text
[workspace]
members = ["crates/cellcored"]
resolver = "2"

[profile.release]
opt-level = "s"
lto = true
codegen-units = 1
strip = true
panic = "abort"
```

## Implementation sequence

1. Create a separate Rust/SQLite host package with migrations, site inventory, viewer/admin separation and audit. Begin with sanitized offline import. For connected enrollment require explicit approval, per-device mutual TLS via established libraries, revocation and rotation. No outbound connection by default or shared fleet secret.
2. Use capped RAM buffering, backoff with jitter, sequence IDs, gap indicators, retention limits and idempotent ingestion. Exclude SIM and subscriber identifiers, coordinates, payloads and secrets. Display last seen, incident summary, read-only drift and shared carrier symptoms with sample count. No fleet writes.
3. Simulate 100 clients for an hour and a 24-hour disconnect with a virtual clock. Test revocation, retry, isolation, local recovery and database restore. Document opt-out and deletion. Check cargo tree --locked -p cellcored excludes controller and database dependencies.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_09_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_09_
cargo test --locked -p cellcore-controller
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

No duplicate rows or cross-site reads; bounded backlog; no local service change during loss. If credentials, isolation or headroom are unresolved, keep offline-only or exclude the preview. Defer SSO, remote policy, multitenancy and fleet OTA.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
