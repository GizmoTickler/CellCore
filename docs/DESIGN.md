# CellCore Design System — Orbital Glass Studio v2

CellCore's web console implements **Orbital Glass Studio v2**: a high-precision carrier-edge instrument built on React 19, TypeScript, and Tailwind CSS v4, shipped as `.br`-only static assets (`< 400 KiB` total flash footprint) and served directly by `cellcored` with zero runtime compression overhead.

Two variable typefaces load locally with zero external CDN requests: **Inter** (prose and tabular labels) and **JetBrains Mono** (RF telemetry, counters, identifiers, IP/CIDR blocks, and AT frames).

---

## Themes & Contrast Modes

Theme state is managed in `src/stores/theme-store.ts` and applied before first paint by `public/theme-init.js` (`.dark` class and `data-sunlight` attribute on `<html>`):

| Mode | Ground (`--og-bg`) | Primary Ink (`--og-ink`) | Accent (`--og-accent`) | Purpose |
|---|---|---|---|---|
| **Obsidian Glass (Dark default)** | `#07090E` | `#F1F5F9` | `#38BDF8` | Primary NOC and evening operation (`:root.dark`) |
| **Ceramic Quartz Glass (Light)** | `#F3F5F9` | `#0B1120` | `#1D4ED8` | Daylight desktop and bench work (`:root`) |
| **Rooftop Sunlight (`21:1`)** | `#FFFFFF` | `#05070B` | `#05070B` | Zero-glare `21:1` high-contrast mode (`[data-sunlight="1"]`) for rooftop `/aim` alignment |

---

## Tokens (`--og-*`)

All semantic styling flows through `--og-*` CSS custom properties in `src/index.css` mapped into Tailwind v4 `@theme inline` tokens. Legacy `--qm-*` CSS variables are prohibited and mechanically rejected by `scripts/audit-parity.mjs`.

| Role | `--og-*` Variables | Tailwind Utilities |
|---|---|---|
| Surfaces | `--og-bg`, `--og-bg-elevated`, `--og-surface`, `--og-surface-solid`, `--og-surface-subtle`, `--og-glass` | `bg-paper`, `bg-rail`, `bg-fill`, `bg-raised` |
| Borders | `--og-border`, `--og-border-strong` | `border-rule`, `border-rule-strong`, `border-ctl` |
| Ink | `--og-ink`, `--og-ink-2`, `--og-muted` | `text-ink`, `text-ink-2`, `text-muted` |
| Accent | `--og-accent`, `--og-accent-ink`, `--og-accent-soft`, `--og-on-accent` | `bg-accent`, `text-accent-ink`, `bg-accent-soft`, `text-on-accent` |
| Semantic State | `--og-good*`, `--og-warn*`, `--og-bad*` | `bg-good`/`text-good-ink`/`bg-good-soft`, `warn`, `bad` |
| Elevation | `--og-shadow`, `--og-scrim` | `shadow-float` |

### Disciplined Glass & Motion Rules

1. **Bounded glass budget (`<= 5` `backdrop-filter` surfaces):** Translucent blur is restricted strictly to floating chrome (`FloatingOmnibar`, `CommitConfirmBanner`, `ConsoleDock`, `InspectorSheet`, and command overlay). Data cards and telemetry grids use opaque/solid surfaces so low-power mobile GPUs stay at 60 fps.
2. **Figures are tabular mono, units are muted sans:** Every measurement renders digits in `JetBrains Mono` (`tabular-nums`) and units in muted `Inter` via `src/lib/format.ts` (`NO_DATA` renders an em dash `—`, never `0` or `N/A`).
3. **Status never relies on color alone:** Every status pill or indicator pairs semantic ink with a word and state dot (`StateWord`).
4. **Reduced motion respected:** `prefers-reduced-motion: reduce` disables non-essential transitions; infinite animations are prohibited outside active in-flight spinners.

---

## Shell Architecture & 6 Studio Tabs (`src/lib/nav.ts`)

Top-level navigation uses a single **Floating Omnibar** on desktop (`>= 1024 px`) and a compact single-row sticky top tab bar on mobile, organized into 6 canonical Studio destinations:

| Route | Studio Tab | Scope |
|---|---|---|
| `/` | **Flight Deck** | Silicon schematic, proactive 5G PHY capacity ceiling (`Mbps`), live WAN throughput, IPAv5.5 offload posture, and failover readiness |
| `/radio` | **RF Studio** | 5G Rel-17/18 Carrier Aggregation (`4CC + 2CC UL-CA`) X-ray, 4-chain MIMO scope, neighbor cell scan, band/mode locks, PCI/ARFCN cell lock, MBN & PHY tuning |
| `/aim` | **Antenna Aim** | Zero-scroll `390×844` iOS Rooftop Aim Cockpit: polar compass + `10°` petal heatmap, WebAudio SINR pitch tone, haptics, WGS-84 Sightline map + Timing Advance ring, `Keep 4×4 RX Awake`, and 4-Port `JackMapper` |
| `/network` | **Dataplane & Edge** | Native QRTR/Netlink bearer control, IPAv5.5/flowtable posture, PHY-coupled UL Smart Queue, `464XLAT` CLAT, RFC 7278 IPv6 `/64` relay, Multi-PDN `802.1Q` VLAN slices, SIM/eSIM (`SGP.22` LPAd)/APN, LAN DHCPv4/IPPT, and `table inet cellcore` firewall/DMZ/port forwards |
| `/tunnels` | **Mesh & Zero Trust** | Pure-Rust kernel WireGuard (`wg0..wg3` + SVG QR export), Cloudflare WARP (consumer & Zero Trust + IPv6 leak-block), Tailscale, and Cloudflare Tunnel (`cloudflared`) |
| `/appliance` | **Vault & OS** | A/B firmware slots, signed `.ipk` / `.tar.gz` OTA, ACME TLS (incl. Google Trust Services EAB & ZoneCore DNS-01), RFC 6238 TOTP MFA, scoped API tokens, security hardening, GNSS/SMS/USSD, LinkWatch, 3-sink notifications, and encrypted config backup |

First-boot provisioning (`setupRequired: true` in `/api/v1/bootstrap`) launches the 4-step vendor-neutral **First-Boot Setup Wizard** before entering the Studio.

---

## Interaction Surfaces (Zero Centered Modals)

Orbital Glass Studio v2 eliminates centered modal dialogs (`0` `Modal` / `ConfirmDialog` components, `0` `window.alert` / `window.confirm` / `window.prompt`):

- **`InspectorSheet` (Right-Hand Slide-Over Drawer):** All detail editors, typed phrase confirmations (HTTP `428`), TOTP step-up prompts (`X-CellCore-Totp`), eSIM QR/activation-code flows, and WireGuard peer editors open in a right-hand slide-over sheet (`bottom` sheet on narrow viewports) that preserves context of live telemetry underneath.
- **`CommitConfirmBanner`:** Unified sticky banner for active keep-or-revert trials across radio bands/mode/cell-lock/MBN/tuning (`pendingRevert`) and firewall ruleset trials (`60 s` auto-rollback), plus safe-mode exit controls. Countdown timers run authoritatively inside `cellcored` (`docs/SAFETY.md`).
- **`ConsoleDock` (`src/components/shell/console/`):** Bottom dock whose six tools (AT console, events, logs, speedtest, ping/traceroute/DNS, link monitors) are always one tap away at every width. The panel resizes from its top edge (drag, double-click, or arrow keys; the height is remembered), closes with `Esc`, and is opaque while open. Tools keep their state while another is showing and only poll while visible. `dock-store.ts` opens a tool from anywhere, `#/diagnostics/*` links open it by URL, and `--og-dock-h` keeps page content and toasts clear of it. `tests/console-dock.spec.ts` covers each tool against a mock that enforces the daemon's request rules.

---

## Code Discipline & Mechanical Quality Gates

Every frontend build and CI run enforces strict structural invariants via `scripts/audit-parity.mjs` and `wire-contracts.json`:

1. **`<= 500 LOC` per file:** Every `.ts`, `.tsx`, and `.css` file under `src/` must stay at or below 500 lines.
2. **100% Bidirectional API ↔ UI Parity:**
   - Every `(HTTP_METHOD, /api/v1/*)` route registered in `crates/cellcored/src/` must have a typed client function in `src/lib/api/*.ts`.
   - Every exported API function in `src/lib/api/*.ts` must have at least one live UI call site reachable from `src/main.tsx`.
   - Direct `fetch("/api/...")` calls outside `src/lib/api/client.ts` are forbidden.
3. **Wire Contract Verification (`wire-contracts.json`):** Rust serializer shapes and TypeScript client schemas are cross-checked against `wire-contracts.json` so field renames or missing enum variants fail CI immediately.
4. **`.br`-Only Flash Budget:** Production builds output precompressed Brotli (`.br`) assets without `.map` sourcemaps, staying under the `400 KiB` flash ceiling enforced in `audit-parity.mjs` (`~350 KiB` including bundled variable fonts).

```bash
# Typecheck, unit tests, production .br build, and full parity + Orbital Glass v2 gate
npx tsc --noEmit && npm test && npm run build && node scripts/audit-parity.mjs
```
