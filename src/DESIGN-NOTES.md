# Design notes for page work

The foundation (tokens, shared components, shell, Status, sign-in) is in place. Every other view
still renders through compatibility shims and has to be restyled. This file says what to build
with, what is gone, and how to look at your work.

## The look in five rules

1. Content sits on the page ground. Sections are separated by hairline rules, not boxed in cards.
   A border (`Group`) is for a set of controls that act together.
2. Numbers are mono, tabular figures (`qm-fig`). Negative values use a true minus (`fmtSigned`,
   `Figure`). Units are small, sans and muted (`qm-unit`).
3. One accent (cobalt) for the primary action, the selected item and series 1 of a chart.
4. Green, amber and red mean state and nothing else, and always come with a word
   (`StateWord`, `Callout`). Never colour alone, never a coloured number without its tier word.
5. Nothing moves unless a value changed. No ambient animation, no gradients, no blur, no glow.

## Tokens (`src/index.css`)

Use the Tailwind utilities; reach for `var(--qm-*)` only inside CSS.

| Purpose | Utilities |
|---|---|
| Grounds | `bg-paper` page, `bg-rail` rail, `bg-fill` sunken or hover, `bg-raised` layers (sheet, menu) |
| Rules | `border-rule` hairline, `border-rule-strong` table head and page head, `border-ctl` controls |
| Ink | `text-ink`, `text-ink-2` secondary, `text-muted` labels |
| Accent | `bg-accent text-on-accent`, `text-accent`, `bg-accent-soft` |
| State | `good`, `warn`, `bad`, each with `-ink` (text) and `-soft` (ground): `text-warn-ink bg-warn-soft` |
| Chart series 2 | `border-series-2` / `var(--qm-series-2)` |

Type scale: `text-2xs` 11, `text-xs` 12, `text-sm` 13, `text-base` 14 (body), `text-md` 16,
`text-lg` 20. Figures: `qm-fig` plus `qm-fig-sm|md|lg|xl|2xl`. Do not write `text-[13.5px]`.
Radius is 6 px for controls and groups and 3 px for small marks. There are no drop shadows except
on layers that float (sheet, menu, toast).

Themes are light and dark (following the OS until the operator picks one) plus Black, a dark
variant. `useThemeStore` / `useAppearance()` hold the choice. Every colour comes from a token, so a
view needs no `dark:` variants.

## Components (`import { ... } from "../../components/ui"`)

| Need | Use |
|---|---|
| Page title, description, page actions | `PageHeader` (the shell shows the title on phones) |
| A section | `Card` + `CardHeader` (`title`, `meta` or `action`), or `<section>` with `qm-sec-h` |
| Two columns divided by a rule | `Cols` (`ratio="wide"` 7/5 or `"even"`), one per row |
| Label / value rows | `KVGrid` + `KV` (`text` for values that are words) |
| Small facts, label above value | `Facts` + `Fact` |
| A table | `DataTable` (`priority: 2 or 3` folds a column into a second line below 640 px) |
| State | `StateWord` (dot + word), `Badge` (compact), `Tag` (mono code such as PCC) |
| A message | `Callout` (`info`, `good`, `warn`, `bad`), one action at most |
| Share of a whole | `Meter` |
| A signal reading | `Readout` (`md`, `xl`, `2xl`), `Scale`, `PortBar`, `SignalBars` |
| Buttons | `Button` (`primary`, `secondary` default, `ghost`, `danger`, `link`; `size="sm"`) |
| Form | `Field` (label, hint, error) around `Input`, `Select`, `Textarea`; `Switch`, `Checkbox`, `Chip` |
| One of a few | `SegmentedTabs` (radio group); `Tabs` for panels inside a view |
| Unsaved changes | `SaveBar` |
| Layers | `Modal` (a sheet below 1024 px), `Sheet`, `Menu` |
| Loading, empty, failed | `Skeleton` (static), `EmptyState`, `LoadError`, `QueryBoundary`, `QueryErrors` |
| Charts | `LineChart`, `BarChart`, `ChartFrame`, `Sparkline` from `components/Charts` and `ui` |
| Events | `EventRow` from `components/obs` |

Charts are SVG, redraw only when data or width change, and take no colour props.

## Patterns

- The page is `PageHeader`, then rows of `Cols` or full-width sections. Look at
  `src/pages/OverviewPage.tsx`: each section is a `React.memo` component that subscribes to the
  store slices it draws, so a telemetry frame re-renders only what changed.
- Section heading: `<div className="qm-sec-h"><span className="qm-eyebrow">Title</span> <span
  className="text-xs text-muted">context</span> <div className="qm-meta">link or small control</div></div>`.
- A link to another view is `<a className="qm-link" href={hrefFor("/cellular", "lock")}>`.
- Phones: one column, 16 px gutters, 44 px touch targets (`qm-touch`), no horizontal page scroll.
  Wide tables fold columns; they do not scroll the page. The tab bar is 60 px plus the safe area
  and the shell already pads the page for it.
- Destructive or link-dropping actions keep their existing confirm flow (`disruptiveFetch`,
  `FailoverWarning`, `TypedConfirm`). This is a re-skin: do not change data wiring.

## Gone, and what replaces it

| Removed | Replacement |
|---|---|
| Skins (aurora, glass, phosphor, obsidian, ...), `skins.css`, `AppearanceDialog`, `data-layout`, `data-density` | Light, Dark, Black, Auto in Preferences and the command palette |
| `HudOscilloscope`, `lib/hud-fx`, `lib/osc-transition`, HUD sounds | `LineChart`; `triggerHaptic` lives in `lib/haptics` |
| `SignalDial` | `Readout` |
| `qm-hud-card`, `qm-reticle`, `qm-scan-alert`, `qm-energy-shimmer`, `qm-dormant-hatch`, `qm-stagger`, `qm-rise`, bloom orbs | nothing: delete the class |
| `qm-sun`, `qm-sun-ink`, `qm-sun-text` gradients | `bg-accent text-on-accent` or a plain `Button variant="primary"` |
| Fraunces / `qm-display` headings | sans, weight 600 to 650; `qm-verdict` only for the Status verdict |
| `berry-*`, `plum`, `sage` colours | accent or neutral |
| `rounded-2xl`, `rounded-full` panels, `shadow-*` | hairline rules; `rounded-[6px]` where a border is needed |

## Compatibility shims to delete as you go

These exist only so unconverted views keep rendering. When your section no longer uses one, leave
it; the last section to stop using it removes it.

- `src/styles/app.css`, block "Names from before the redesign": `qm-card`, `qm-hud-card`,
  `qm-dialog`, `qm-subcard`, `qm-sun*`, `qm-display`, `qm-tabular`, `qm-live-dot`, `qm-fade-x`.
- `src/index.css`: aliases `surface`, `sunk`, `line`, `line-strong`, `ember*`, `jade*`,
  `saffron*`, `crimson*`, `berry*`, and the flattened `rounded-lg..3xl` and `shadow-*` scales.
- Components: `Button` variants `tier1|tier2|tier3|success`, `Badge` variants `sage|plum`,
  `Meter` tones `sun|berry|ember|jade|saffron|crimson`, `CardHeader icon`, `StatTile icon`,
  `PageHeader onSubChange`, `LiveDot` legacy tones.
- `components/Charts`: `InteractiveAreaChart`, `SmoothAreaChart`, `DualAreaChart`, `SeriesConfig`.
- `lib/motion`: `useSpringRef`, `RollingNumber` (they no longer animate).
- Local copies of shared things: `pages/admin/shared.tsx` (`LoadError`, `DataTable`, `Notice`),
  `pages/network/shared.tsx` (`BigValue`, `FieldLabel`), `pages/system/parts.tsx`.

## Checks before merging a section

Run from the repo root; each should print nothing for the files you own.

```sh
grep -rnE "backdrop-filter|linear-gradient|radial-gradient" src
grep -rnE "qm-(hud-card|reticle|scan-alert|energy-shimmer|dormant-hatch|stagger|rise|sun|display|card|subcard)" src/pages
grep -rnE "berry|stone-[0-9]|dial-[abc]|shadow-pop|data-layout|data-density" src
grep -rnE "text-\[[0-9.]+(px|rem)\]" src/pages
grep -rnE "Plus Jakarta|Fraunces|fraunces|plus-jakarta" src index.html vite.config.ts
grep -rnE "animation:.*infinite|animate-(pulse|ping|bounce)" src
```

Known hit today: `HEAT_GRADIENT` in `pages/system/parts.tsx` (System section to replace with a
`Scale`-style track). `animate-spin` is allowed only on a spinner that is on screen while a
request is in flight.

Then `npx tsc --noEmit`, `npm test`, `npm run build`.

## Looking at your work

```sh
node scripts/dev/shots.mjs /cellular/bands /cellular/lock      # builds, serves, screenshots
node scripts/dev/shots.mjs --no-build --full --sizes phone /network/usage
node scripts/dev/shots.mjs --scenario degraded /               # or "/@offline" per route
npm run build && node scripts/dev/mock-server.mjs              # browse http://127.0.0.1:4173/
```

PNGs land in `shots/` (gitignored) as `<route>-<phone|desktop>-<light|dark>.png`. The run lists
console errors, pages wider than the phone viewport, and API paths with no fixture. Fixtures live
in `scripts/dev/fixtures/`: `core.mjs` (bootstrap, live frames, Status data) and `views.mjs` (one
entry per view endpoint; its header lists the endpoints that still need one). Add the fixture for
your view first, so you are styling real-looking data and not an error state.

Budget: critical-path JS + CSS (brotli) must not grow. `src/index.css` is on the sign-in path, so
console-only classes go in `src/styles/app.css`, and the sign-in page imports neither the `ui`
barrel nor `tailwind-merge`.
