# CellCore design system

The console looks like an instrument: a flat faceplate, hairline rules instead of boxes, one
cobalt accent, and figures set in a monospaced face. There is one look, in light and dark, plus a
true-black variant of dark for OLED phones (`data-skin="black"`). Light/dark is the `.dark` class
on `<html>`; the mode is `auto` (follows the device, the default), `light` or `dark`, stored per
browser under `qm-theme-mode`. `public/theme-init.js` applies the choice before first paint and
must stay in step with `src/stores/theme-store.ts`.

Two faces load: Inter (text) and JetBrains Mono (figures, identifiers, code). Nothing else.

## Principles

1. **Rules, not boxes.** A page is a head with a strong rule, then sections separated by
   hairlines. A border around something means "these controls act together" (`Group`), never
   decoration. No gradients, no blur, no shadows except on layers that float (menus, sheets).
2. **One accent.** Cobalt marks the primary action, the selected tab, links and the series you
   are looking at. Green, amber and red mean good, warning and bad, and nothing else. A category
   is a neutral tag, not a colour.
3. **Figures are mono, units are not.** A number is set in JetBrains Mono with tabular digits; its
   unit follows in Inter, smaller and muted (`Fig`, or `KV`/`StatTile`, which split it for you).
4. **Say it the same way everywhere.** Every duration, date, percentage and link speed comes from
   `src/lib/format.ts` (below). A view does not format its own.
5. **Status is a word with a dot.** `StateWord` (dot + word in the tone's ink). Colour alone never
   carries a state.
6. **A row ends in at most two quiet actions.** Three or more fold into one "more" menu
   (`RowActions`). The one filled button on a page is its primary action.
7. **Plain language.** Labels say what a thing does for the person; the protocol term is a `Term`
   with its explanation one tap away.

## Files

| File | Holds | Loaded |
|---|---|---|
| `src/index.css` | Tokens, the `@theme` mapping, and only the classes sign-in and the boot screens use (`qm-fig`, `qm-dot`, `qm-btn`, `qm-input`, `qm-callout`, `qm-skel`) | Always (critical path); keep it under 450 lines |
| `src/styles/app.css` | Everything the signed-in console uses, in `@layer components` so a utility class always wins | With `AuthedApp`, after sign-in |
| `src/components/ui.tsx` | The barrel every view imports from; the pieces live in `src/components/ui/` | |
| `src/components/Charts.tsx` | `LineChart`, `BarChart` (hand-written SVG) | With the views that chart |
| `src/lib/format.ts` | Number, unit, date and duration formatting | |

## Tokens

Colours are roles. Use the utility, never a hex value and never a `dark:` pair.

| Role | Utilities |
|---|---|
| Ground | `bg-paper` (page), `bg-rail` (side rail), `bg-fill` (wells, code, meter tracks), `bg-raised` (menus, sheets, groups) |
| Lines | `border-rule` (hairline), `border-rule-strong` (page head, table head), `border-ctl` (inputs, buttons) |
| Text | `text-ink`, `text-ink-2` (secondary), `text-muted` (labels, units, meta) |
| Accent | `bg-accent` + `text-on-accent`, `text-accent-ink` (links), `bg-accent-soft` |
| State | `good`, `warn`, `bad`: each has `bg-*` (marks), `text-*-ink` (words) and `bg-*-soft` (callouts) |
| Second series | `series-2` (the dashed line in a two-series chart) |

Type scale: `text-2xs` 11, `text-xs` 12, `text-sm` 13, `text-base` 14 (body), `text-md` 16,
`text-lg` 20 (page title). Figures: `qm-fig` with `qm-fig-sm|md|lg|xl|2xl`. Do not write
`text-[13.5px]`.

Radius: `rounded-mark` 2 (bars, swatches), `rounded-tag` 3 (tags, focus rings on text),
`rounded-ctl` 6 (inputs, buttons, groups), `rounded-sheet` 12 (dialogs, sheets). The only shadow is
`shadow-float`, for layers that float above the page.

Sizes that change with the device: `--qm-ctl-h` and `--qm-row-h` are 36 px with a mouse and 44 px
on a touch screen; `--qm-gutter` is 32 px, 16 px below 1024 px.

## Formatting (`src/lib/format.ts`)

| What | Helper | Reads |
|---|---|---|
| Duration, uptime | `formatDuration(seconds)` | `2m 5s`, `1h 2m`, `4d 18h` (two units) |
| When something happened | `formatWhen(t)` / `formatAgo(elapsedSeconds)` | `just now`, `12 s ago`, `5 min ago`, then `4 Dec 18:59` |
| Date, time, both | `formatDate`, `formatClock`, `formatDateTime` | `4 Dec`, `18:59`, `4 Dec 18:59` (24-hour; the year only when it is not this one) |
| Day key from the daemon | `formatDayKey("2026-11-22")` | `22 Nov` |
| Percentage | `formatPercent(n)` | `52%` (no space) |
| Link speed | `formatLinkSpeed(2500)` | `2.5 Gb/s` |
| Throughput | `formatBitrate`, `bitrateParts`, `formatMbps` | `39.5 Mbps` |
| Data | `formatBytes` (decimal), `formatBinaryBytes` (storage), `formatPlan` | `57.1 GB`, `47.6 MiB`, `100 GB` |
| Temperature | `formatTemp(c, unit)` | `52 °C` |
| Signed figure | `fmtSigned(n)` | `−75` |

`splitUnit("31 ms")` gives `{ value, unit }` for a caller that sets the two itself. A value that is
missing is `NO_DATA` (an em dash), never `0` or `N/A`.

## Components

- **Page**: `PageHeader` (title, one line of description, page actions). On a phone the title is
  in the shell header, so the head shows the description with the actions in one row under it,
  the primary action taking the spare width. Whatever follows the head starts 24 px below its
  rule; a tab strip that opens a page starts 12 px below.
- **Sections**: `Card` (a section between hairlines) with `CardHeader` (eyebrow, optional
  description, `meta` or `action` on the right). The eyebrow sits at the same height whether or
  not the heading carries a control. `Cols` puts two sections side by side from 1024 px (7 / 5, or
  `ratio="even"`); `Group` is the one bordered container.
- **Facts**: `KV`/`KVGrid` (label left, value right), `Facts`/`Fact` (label above value, in a
  grid), `StatTile` (one large figure), `Fig` (a figure with its unit), `Readout` and `Scale`
  (a signal figure against its quality bands), `PortBar`, `Meter`.
- **Tables**: `DataTable`. Numbers are right-aligned mono; a right-aligned column followed by a
  left-aligned one gets a wider gutter so the two do not read as one. Below 640 px the columns
  marked `priority` 2 and 3 fold under each row as a quiet line of `label value` pairs. Row
  actions go through `RowActions`.
- **Controls**: `Button` (`primary`, `secondary`, `ghost`, `link`, `danger`; `destructive` marks
  a quiet action that removes something), `Input`, `Select`, `Textarea`, `Checkbox`, `Chip`,
  `Switch`, `SegmentedTabs` (one choice of a few), `Tabs` (panels of one view: one strip
  everywhere, a hairline with a 2 px accent line under the selected tab), `ScrollRow` (a row that
  scrolls sideways and shows a chevron on the side with more), `Field` (label, hint, control),
  `SaveBar`, `CopyButton`, `TypedConfirm`.
- **Status**: `StateWord`, `LiveDot`, `Badge`/`Tag` (neutral unless it is a state), `Callout`
  (the one message block: info, good, warn, bad), `EmptyState`, `Skeleton`, `LoadError`,
  `QueryErrors`.
- **Layers**: `Modal`, `Sheet`, `Menu`, `Term`, toasts. Destructive actions confirm in a `Modal`
  that says plainly what happens (downtime, data loss); the ones that cannot be undone also ask
  for a typed word.
- **Action bar** (`.qm-actionbar`): the keep-or-revert bar for a radio change on trial
  (`BandRevertHost`), fixed under the main column and above the phone tab bar, `warn-soft` while it
  counts down, `bad-soft` while the daemon retries a refused revert. The countdown and the revert run
  in the daemon (docs/SAFETY.md); the bar only mirrors `pendingRevert`. While it is up the save bar
  steps aside.
- **Banner**: one line under the top bar, the most serious first. Safe mode outranks everything and
  cannot be dismissed; its action restarts the daemon behind a confirm dialog.
- **Typed phrases**: a `ConfirmDialog` with `phrase` hands the caller what was typed, and the caller
  sends that, never a constant. A 428 that names a different phrase reopens the dialog with it.
- **Charts**: `LineChart` (axis ticks on 1/2/5 steps, at most two series, the second dashed,
  event markers labelled above the plot) and `BarChart` (neutral bars, the current one in ink,
  `annotate` labels the peak). No legends that need colour to read.

## Navigation map (`src/lib/nav.ts`)

`/` Status · `/cellular` Cellular (SIM & APN, Bands & Mode, Advanced Radio, Cell Lock, Antenna Aim,
Cell Scan) · `/network` Network (LAN & Ethernet, TTL/MTU/DNS, Data Usage, Data Path, Cloudflare,
Tailscale) · `/diagnostics` Diagnostics (Speedtest, LinkWatch, Latency, AT Console, SMS, Events) ·
`/system` System (Device, Internals, Logs, Alerts & Schedule, Updates, Backup & Restore, Security,
Preferences) · `/admin` Admin: the OpenWrt functions LuCI used to cover.

From 1024 px the shell is a side rail and a top bar with the live link summary. On phones the
bottom bar is Status, Cellular, Network, Diagnostics and **More**; the More sheet lists every
System and Admin view plus the console actions. Restart and Sign out live in the account menu.

## Layout rules

- Status shows its first three rows (link and signal, throughput and usage, carriers and
  antennas) without scrolling in a 1440 × 900 window.
- It must work at 375 px: columns stack, tables fold, nothing scrolls sideways except a
  `ScrollRow`. `scripts/dev/shots.mjs` reports any page wider than its viewport as an error.
- On a touch screen every control is at least 44 × 44 px. Small text links, switches and icon
  buttons get there with an invisible hit area (`qm-hit`, and built into `qm-link`, `qm-term`,
  `qm-switch`, `qm-iconbtn`), not by growing.
- The last `Field` of a group has no rule under it; a section never ends in two rules.

## Performance rules

- No `backdrop-filter`, gradients or animated shadows. Animate `transform` and `opacity` only, and
  nothing loops: `animate-spin` is allowed only on a spinner that is on screen while a request is
  in flight.
- `data-motion="reduced"` (Preferences) and `prefers-reduced-motion` remove transitions.
- A style that only the signed-in console needs goes in `app.css`, not `index.css`.
- The live WebSocket is closed after the tab has been hidden for a while and reopened on return;
  a view that must keep it (speed test, Antenna Aim with audio) calls `holdTelemetry()`.

## Checking a change

```sh
npx tsc --noEmit && npm test && npm run build

# Screenshots of the built console against the local mock server (scripts/dev/, not shipped).
node scripts/dev/shots.mjs all                      # every view, phone + desktop, light + dark
node scripts/dev/shots.mjs --sizes phone /network/usage
node scripts/dev/shots.mjs --no-shot --eval scripts/dev/audits/layout.js all   # head-to-section gap, small tap targets

# Each of these should print nothing.
grep -rnE "backdrop-filter|linear-gradient|radial-gradient" src
grep -rnE "text-\[[0-9.]+(px|rem)\]|rounded-\[[0-9]+px\]" src
grep -rnE "animation:.*infinite|animate-(pulse|ping|bounce)" src
grep -rnE "toLocale(Date|Time)?String\(\[?\]?,? ?\{" src/pages
```

Look at the screenshots before calling a view done: a phone and a desktop capture, in light and
in dark.
