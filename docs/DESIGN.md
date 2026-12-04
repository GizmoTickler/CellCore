# CellCore design system

One UX, one product theme and five alternates. Every component is written against **semantic
tokens**. A theme (`data-skin` on `<html>`) supplies the token values plus a default **layout**
(`data-layout`: `rail` sidebar, `top` bar, `dock`) and **density** (`data-density`: `cozy` |
`compact`). Light/dark is the `.dark` class on `<html>`; the mode is `auto` (follows the OS, the
default), `light` or `dark` (`qm-theme-mode`). Two themes are `darkOnly`.

| Theme | Layout | Density | Character |
|---|---|---|---|
| Prism (default) | rail | cozy | The product theme: light and dark, follows the device |
| Midnight | rail | cozy | Instrument-panel navy with a cyan accent |
| Ember | rail | cozy | Warm paper, serif display face (Fraunces, loaded only with this theme) |
| Swiss Mono | top | compact | Black and white with one signal accent |
| Obsidian | rail | compact | True black for OLED screens (dark only) |
| Phosphor | dock | compact | Green-screen terminal (dark only) |

Prism lives in `src/index.css`; the alternates are in `src/styles/skins.css`, a separate stylesheet
that is fetched only when one of them is selected. `src/stores/theme-store.ts` (`SKINS`) lists them
and maps the names of retired themes to the closest remaining one. `public/theme-init.js` applies
the saved choice before first paint and must stay in step with the store. Users switch from
Appearance or ⌘K; choices persist per browser.

The first paint preloads two faces only: Plus Jakarta Sans (text and display) and JetBrains Mono.

The signature accent is `qm-sun`, the theme's gradient. Use it sparingly, for the one thing on a
screen that matters most.

## Principles

1. **Answer first.** Every view opens with the verdict (is it healthy, what is it doing), then the
   detail. Don't show the same fact twice on one screen. The Status headline, the sidebar capsule
   and the header pill all read `useLinkVerdict()` (`src/lib/link-verdict.ts`): connectivity
   first, signal quality second.
2. **Nothing invented.** A value the gateway did not report is shown as "—" (`NO_DATA`), never as
   a plausible default. A view whose first load failed shows `LoadError`/`QueryErrors` with Retry,
   not empty controls.
3. **One threshold table.** Every grading of RSRP, RSRQ or SINR (colour, bars, words, speech)
   comes from `src/lib/signal.ts`. Units and rounding come from `src/lib/format.ts`: data volumes
   in decimal units (GB), memory in binary units (GiB), a space before every unit.
4. **One accent per region.** A card gets at most one gradient or solid-ember element. Everything
   else is ink and muted text on paper or surface.
5. **Status is semantic, not decorative.** jade = good, saffron = attention, crimson = bad,
   ember = brand/action, berry = upload/secondary series. Never use status colors for decoration.
6. **Numbers are the hero.** Key values use the display face (`qm-display`). Labels are
   small, muted and sentence-case. Units sit smaller beside the number.
7. **Every view is a URL.** Sub-views live in the hash (`#/cellular/bands`) through `useSubRoute`,
   so the rail, the ⌘K palette and the back button all work.
8. **Plain language.** Prefer "Lock to this cell" over "Apply PCI/ARFCN constraint". Keep the
   3GPP term as secondary text when it helps experts.

## Tokens (Tailwind utilities, flip automatically in dark mode, never hand-pair `dark:` variants)

| Role | Utilities |
|---|---|
| Page / card / raised / sunken fill | `bg-paper` `bg-surface` `bg-raised` `bg-sunk` |
| Borders | `border-line` `border-line-strong` |
| Text | `text-ink` (primary) `text-ink-2` (secondary) `text-muted` (labels/meta) |
| Brand / action | `bg-ember` (fill; put `text-on-ember` on it) `text-ember-ink` `bg-ember-soft` |
| Good | `bg-jade` `text-jade-ink` `bg-jade-soft` |
| Attention | `bg-saffron` `text-saffron-ink` `bg-saffron-soft` |
| Bad | `bg-crimson` `text-crimson-ink` `bg-crimson-soft` |
| Secondary series / upload | `bg-berry` `text-berry-ink` `bg-berry-soft` |
| Signature | `qm-sun` (bg gradient), `qm-sun-text` (gradient text) |
| Type | `qm-display` (numerals/headings), `font-mono` (JetBrains Mono), `qm-eyebrow` (caps label), `qm-tabular` |
| Surfaces | `qm-card` (solid, radius 1.4rem), `qm-subcard` (sunk tile), `qm-chrome` (fixed bars), `qm-scrim` (dialog backdrop) |
| Touch | `qm-btn`, `qm-field`, `qm-touch` (44 px minimum on coarse pointers), `qm-hit` (enlarges the hit area of a small control) |

Token names are roles, not hues: `ember` is "brand" in every theme even when it is cyan or pink.
Never use `text-white` on `bg-ember`/`qm-sun`; use `text-on-ember` (dark text in Phosphor). SVG colors go in `style={{ stroke: "var(--qm-…)" }}`, never presentation
attributes, because attributes do not resolve `var()`.

Opacity modifiers work on every token (`bg-ember/15`, `border-jade/40`).
`stone-*` is remapped to a warm scale, but new code uses the semantic tokens above.
**No raw hex in components.** Charts that need literal colors read CSS vars (`var(--qm-ember)`).

## Components (`src/components/ui.tsx`)

- `PageHeader section sub onSubChange title? hint? actions?`: every page starts with it. It shows the
  section eyebrow, the active sub-view title and hint, and the sub-view chips wherever the layout
  has no sub-nav of its own (phones, dock). Pages must **not** render their own top-level tab bar.
- `Card`, `CardHeader title subtitle icon action`: CardHeader titles are display face.
- `Badge variant=neutral|success|warning|danger|plum|sage|info dot?`: pill.
- `Button variant=primary|tier1 (sun gradient, hero CTA only)|tier2 (ink)|tier3 (soft ember)|secondary|ghost|danger|success size=sm|md|lg`.
- `StatTile`, `Meter pct tone`, `SignalDial`, `SignalGauge`, `signalQuality(rsrp, sinr)`, `LiveDot`, `Kbd`.
- `SegmentedTabs`: only for *local* toggles inside a card (chart range, unit), not page navigation.
- `Input`, `Select`, `Switch`, `CopyButton`, `Skeleton`, `Modal` (Esc closes), `ToastViewport`.
- `LoadError`, `QueryErrors`, `QueryBoundary`, `EmptyState`: the inline error, empty and loading states.
- `Term k`: a radio term with its plain-language explanation from `src/lib/glossary.ts`.
- `TypedConfirm word onMatch`: "type WORD to continue" for actions that cannot be undone.
- `KeepOrRevert`: after a change that can cut the link (bands, network mode) the previous
  settings come back unless the owner confirms within two minutes.
- `ReconnectOverlay`: shown while the gateway restarts; it reloads the console when it is back.
- Feedback goes through the global toast store: `useToastStore((s) => s.push)(title, "success"|"error"|"info", description?)`.
  Don't add per-page inline toast banners.

## Navigation map (`src/lib/nav.ts`)

`/` Status · `/cellular` Cellular (SIM & APN, Bands & Mode, Advanced Radio, Cell Lock, Antenna Aim,
Cell Scan) · `/network` Network (LAN & Ethernet, TTL/MTU/DNS, Data Usage, Data Path, Cloudflare,
Tailscale) · `/diagnostics` Diagnostics (Speedtest, LinkWatch, Latency, AT Console, SMS, Events) ·
`/system` System (Device, Internals, Logs, Alerts & Schedule, Updates, Backup & Restore, Security,
Preferences) · `/admin` Admin: the OpenWrt functions LuCI used to cover. Both backups (CellCore
settings and the whole OpenWrt configuration) are under System › Backup & Restore.

On phones the bottom bar is Status, Cellular, Network, Diagnostics and **More**; the More sheet
lists every System and Admin view plus the console actions (`mobileMore`). In the top-bar layout
section labels show from `xl` up (icons with tooltips below).

## Performance rules

- No `backdrop-filter` on anything that repeats or scrolls. Cards and pills are solid. At most one
  blurred layer exists (the desktop top bar, full motion only).
- Animate `transform` and `opacity` only. No animated `box-shadow` or `filter`, no SVG blur filters
  on elements that change.
- A canvas draws when its data changes and then stops; there is no idle animation loop.
- Motion has three levels (`data-motion`: `reduced`, `balanced`, `full`); `prefers-reduced-motion`
  selects `reduced`. Haptics and sounds are off until switched on in Appearance.
- The live WebSocket is closed after the tab has been hidden for a while and reopened on return;
  a view that must keep it (speed test, Antenna Aim with audio) calls `holdTelemetry()`.

## Layout

- The content column is max 1240px. Use a 12-col grid at `lg`. Give the primary task the wider
  column, with supporting/context content on the right.
- Card padding is `p-[var(--qm-pad)]` (what `Card` uses) so it follows density.
- Spacing rhythm: page sections `space-y-6`, card gap `gap-5`, inside cards `space-y-4`.
- Body text is 13–14px. Use 11px only for meta. No text below 10.5px.
- Tables: `bg-sunk` header, `divide-line` rows, numbers right-aligned with `qm-tabular`.
- Destructive actions confirm in a `Modal` and say plainly what happens (downtime, data loss);
  the ones that cannot be undone also ask for a typed word.
- It must work at 375px width: stack the columns, keep tables horizontally scrollable, and keep tap targets at 44px or more on touch screens.
