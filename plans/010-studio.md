# V7-10 | Make one verdict visible everywhere

CellCore 7.0 · 27 December 2026 · P1 · Effort/risk: L/Medium · Depends on: 06, 07, 08. Proposed changes, not completed work.

## Goal and drift check

The header, sidebar, dock and headline already share a hook. Preserve it rather than adding a competing health calculation. Work from a clean approved integration head on branch integ/v7-studio. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- src/lib src/pages/flight src/pages/FlightDeckPage.tsx src/stores src/types src/components/shell scripts/dev/mock-server.mjs tests/v7-assurance.spec.ts tests/fixtures/v7 docs/DESIGN.md
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, src/lib/use-link-verdict.ts:6-16:

```text
/**
 * The one link verdict, computed from the live stores. The Status headline, the sidebar capsule,
 * the header pill and the dock status line all call this, so they always agree.
 */
export function useLinkVerdict(): LinkVerdict {
  const wsStatus = useWsStore((s) => s.status);
  const stale = useWsStore((s) => s.stale);
  const everConnected = useWsStore((s) => s.lastFrameAt != null);
  const hydrated = useWsStore((s) => s.hydrated);
  const modemAnswering = useWsStore((s) => s.modem?.answering ?? null);
  const serving = useWsStore((s) => s.modem?.serving ?? null);
```

## Implementation sequence

1. Add typed decoding and store support. Feed server evidence into useLinkVerdict; mark a v6 fallback limited evidence. Separate management connection, gateway and customer path. Test missing endpoint, unknown schema, no SIM, unknown client IPv4, DNS degradation, verified router report, pending trial and stale stream.
2. Add a Flight Deck assurance card and right inspector timeline with age, confidence, affected service, next check, recommendation and actual action. Reuse StudioCard and StatusPill. Keep the amber trial strip dominant, no centered modal, controller requirement, extra live modem requests or external fonts.
3. Add src/lib/__tests__/v7-assurance.test.mjs and tests/v7-assurance.spec.ts following tests/console-dock.spec.ts and createMockServer. Check dark/light/sunlight, 390x844 and desktop, keyboard, offline assets, stream expiry without new frames and explicit rollback visibility.

## Tests and acceptance

Start with a failing contract case. Use local synthetic fixtures, never live credentials in CI. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
node --test src/lib/__tests__/v7-assurance.test.mjs
npm test && npm run build && npx --no-install playwright test tests/v7-assurance.spec.ts
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

All four surfaces agree. No false green, hidden rollback, overflow or new external calls. Each changed TSX ≤500 lines. Count staged web bytes, not raw dist. Move large history to host if oversized.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
