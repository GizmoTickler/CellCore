import { RefreshCw } from "lucide-react";
import { Button, Callout, Card, CardHeader, Chip, Field, PageHeader, SaveBar, SegmentedTabs, Skeleton, Term } from "../../components/ui";
import { cn } from "../../lib/utils";
import type { CarrierComponent, ServingCellInfo } from "../../types/cellcore";

export type BandGroupId = "sa" | "nsa" | "lte";

/** US-centric band facts: centre frequency (MHz) and the name people know it by. */
const BAND_INFO: Record<string, { mhz: number; name: string; duplex: "FDD" | "TDD" }> = {
  "2": { mhz: 1900, name: "PCS", duplex: "FDD" },
  "4": { mhz: 1700, name: "AWS-1", duplex: "FDD" },
  "5": { mhz: 850, name: "Cellular", duplex: "FDD" },
  "7": { mhz: 2600, name: "IMT-E", duplex: "FDD" },
  "12": { mhz: 700, name: "Lower 700", duplex: "FDD" },
  "13": { mhz: 700, name: "Upper 700", duplex: "FDD" },
  "14": { mhz: 700, name: "FirstNet", duplex: "FDD" },
  "17": { mhz: 700, name: "Lower 700", duplex: "FDD" },
  "25": { mhz: 1900, name: "PCS+G", duplex: "FDD" },
  "26": { mhz: 850, name: "ESMR", duplex: "FDD" },
  "29": { mhz: 700, name: "SDL", duplex: "FDD" },
  "30": { mhz: 2300, name: "WCS", duplex: "FDD" },
  "38": { mhz: 2600, name: "TD 2600", duplex: "TDD" },
  "41": { mhz: 2500, name: "BRS", duplex: "TDD" },
  "46": { mhz: 5200, name: "LAA", duplex: "TDD" },
  "48": { mhz: 3550, name: "CBRS", duplex: "TDD" },
  "66": { mhz: 1700, name: "AWS-3", duplex: "FDD" },
  "70": { mhz: 1700, name: "AWS-4", duplex: "FDD" },
  "71": { mhz: 600, name: "600 MHz", duplex: "FDD" },
  "77": { mhz: 3700, name: "C-band", duplex: "TDD" },
  "78": { mhz: 3500, name: "C-band", duplex: "TDD" },
  "79": { mhz: 4700, name: "4.7 GHz", duplex: "TDD" },
};

type Tier = "low" | "mid" | "high";
const TIERS: { id: Tier; label: string; range: string; hint: string }[] = [
  { id: "low", label: "Low", range: "under 1 GHz", hint: "Long reach, gets indoors" },
  { id: "mid", label: "Mid", range: "1 to 3 GHz", hint: "Balanced speed and range" },
  { id: "high", label: "High", range: "over 3 GHz", hint: "Most capacity, shortest reach" },
];

function tierOf(band: string): Tier {
  const mhz = BAND_INFO[band]?.mhz ?? 2000;
  if (mhz < 1000) return "low";
  if (mhz < 3000) return "mid";
  return "high";
}

function freqLabel(band: string): string {
  const mhz = BAND_INFO[band]?.mhz;
  if (!mhz) return "";
  return mhz >= 1000 ? `${(mhz / 1000).toFixed(mhz % 1000 === 0 ? 0 : 1)} GHz` : `${mhz} MHz`;
}

const MODES = [
  { id: "AUTO", label: "Automatic", hint: "5G and LTE; the modem decides." },
  { id: "LTE:NR5G", label: "LTE + 5G", hint: "Both, preferring an LTE anchor." },
  { id: "NR5G", label: "5G only", hint: "Never falls back to LTE." },
  { id: "LTE", label: "LTE only", hint: "The 5G radio stays off." },
];

const NR_MODES = [
  { id: "0", label: "SA + NSA", short: "SA + NSA", hint: "Both kinds of 5G are allowed." },
  { id: "1", label: "NSA only", short: "SA off", hint: "5G rides on an LTE anchor; standalone is off." },
  { id: "2", label: "SA only", short: "NSA off", hint: "Standalone 5G only; no LTE anchor." },
];

const GROUP_HINT: Record<BandGroupId, string> = {
  sa: "5G that connects on its own, without LTE.",
  nsa: "5G carriers added on top of an LTE connection.",
  lte: "4G. Also the anchor for non-standalone 5G.",
};

export interface BandGroup {
  id: BandGroupId;
  title: string;
  term: string;
  prefix: "n" | "B";
  supported: string[];
  selected: string[];
  saved: string[];
}

export function BandsView({
  loading,
  groups,
  modePref,
  setModePref,
  nrDisable,
  setNrDisable,
  savedModePref,
  savedNrDisable,
  busy,
  serving,
  carriers,
  onToggle,
  onSetGroup,
  onReload,
  onApply,
}: {
  loading: boolean;
  groups: BandGroup[];
  modePref: string;
  setModePref: (v: string) => void;
  nrDisable: string;
  setNrDisable: (v: string) => void;
  savedModePref?: string;
  savedNrDisable?: string;
  busy: string | null;
  serving: ServingCellInfo | null;
  carriers: CarrierComponent[];
  onToggle: (group: BandGroupId, band: string) => void;
  onSetGroup: (group: BandGroupId, bands: string[]) => void;
  onReload: () => void;
  onApply: () => void;
}) {
  const isSa = Boolean(serving?.rat?.toUpperCase().includes("SA") && !serving?.rat?.toUpperCase().includes("NSA"));
  const inUse = (g: BandGroupId, band: string) =>
    carriers.some((c) => {
      const nr = /^n/i.test(c.band);
      const num = c.band.replace(/\D/g, "");
      if (num !== band) return false;
      if (g === "lte") return !nr;
      if (g === "sa") return nr && isSa;
      return nr && !isSa;
    });

  const modeChanged = savedModePref != null && savedModePref !== modePref;
  const nrChanged = savedNrDisable != null && savedNrDisable !== nrDisable;

  const diffs = groups.map((g) => ({
    g,
    added: g.selected.filter((b) => !g.saved.includes(b)),
    removed: g.saved.filter((b) => !g.selected.includes(b)),
  }));
  const changeCount = diffs.reduce((n, d) => n + d.added.length + d.removed.length, 0) + (modeChanged ? 1 : 0) + (nrChanged ? 1 : 0);
  const pending = changeCount > 0;
  const droppingLive = groups.some((g) => g.saved.some((b) => inUse(g.id, b) && !g.selected.includes(b)));
  const emptyGroup = groups.find((g) => g.selected.length === 0);

  const modeLabel = MODES.find((m) => m.id === modePref)?.label ?? modePref;
  // A mode the modem reports that is not one of the four offered still shows as selected.
  const modeOptions = MODES.some((m) => m.id === modePref) ? MODES : [...MODES, { id: modePref, label: modePref, hint: "Set outside this page." }];
  const aggregated = carriers.filter((c) => c.role === "SCC").map((c) => c.band);

  const summary = [
    modeChanged ? `Mode ${modeLabel}` : "",
    nrChanged ? `5G ${NR_MODES.find((m) => m.id === nrDisable)?.short ?? nrDisable}` : "",
    ...diffs.map(({ g, added, removed }) =>
      added.length + removed.length > 0
        ? `${g.title}: ${[...added.map((b) => `+${g.prefix}${b}`), ...removed.map((b) => `−${g.prefix}${b}`)].join(" ")}`
        : ""
    ),
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <div className={cn(pending && "max-lg:pb-16")}>
      <PageHeader
        section="/cellular"
        sub="bands"
        hint={
          serving ? (
            <>
              Connected on <span className="qm-fig text-ink">{serving.band}</span>
              {aggregated.length > 0 && (
                <>
                  {" "}
                  with <span className="qm-fig text-ink">{aggregated.join(", ")}</span> aggregated
                </>
              )}
              .
            </>
          ) : undefined
        }
        actions={
          <Button onClick={onReload} title="Discard edits and read the settings from the modem again">
            <RefreshCw className="h-4 w-4" aria-hidden />
            Refresh
          </Button>
        }
      />

      <Card>
        <CardHeader title="Network" />
        <Field
          label="Network mode"
          hint={modeOptions.find((m) => m.id === modePref)?.hint}
          edited={modeChanged}
        >
          {loading ? (
            <Skeleton className="h-9 max-w-md" />
          ) : (
            <SegmentedTabs ariaLabel="Network mode" stretch options={modeOptions} value={modePref} onChange={setModePref} />
          )}
        </Field>
        <Field
          label={
            <>
              5G mode <span className="ml-1 font-normal text-muted">(<Term k="nsa">SA and NSA</Term>)</span>
            </>
          }
          hint={NR_MODES.find((m) => m.id === nrDisable)?.hint}
          edited={nrChanged}
          className="!border-b-0"
        >
          {loading ? (
            <Skeleton className="h-9 max-w-sm" />
          ) : (
            <SegmentedTabs ariaLabel="5G mode" stretch options={NR_MODES} value={nrDisable} onChange={setNrDisable} />
          )}
        </Field>
      </Card>

      <Card>
        <CardHeader
          title={
            <>
              Allowed <Term k="band">bands</Term>
            </>
          }
          subtitle="The modem only connects on bands that are ticked. A dot marks a band it is using right now."
        />
        {groups.map((g) => {
          const tiers = TIERS.map((t) => ({ ...t, bands: g.supported.filter((b) => tierOf(b) === t.id) })).filter((t) => t.bands.length > 0);
          const live = g.supported.filter((b) => inUse(g.id, b));
          const edited = g.selected.join(",") !== g.saved.join(",");
          return (
            <Field
              key={g.id}
              label={g.title}
              edited={edited}
              hint={
                <>
                  {GROUP_HINT[g.id]}
                  <span className="mt-1.5 block qm-fig text-ink-2">
                    {g.selected.length} of {g.supported.length} allowed
                  </span>
                  {live.length > 0 && <span className="block text-good-ink">In use now: {live.map((b) => g.prefix + b).join(", ")}</span>}
                  <span className="mt-2 flex gap-4">
                    <Button variant="link" onClick={() => onSetGroup(g.id, [...g.supported])}>
                      All
                    </Button>
                    <Button variant="link" onClick={() => onSetGroup(g.id, [])}>
                      None
                    </Button>
                    {edited && (
                      <Button variant="link" onClick={() => onSetGroup(g.id, [...g.saved])}>
                        Undo
                      </Button>
                    )}
                  </span>
                </>
              }
            >
              {loading ? (
                <Skeleton className="h-24" />
              ) : (
                <div className="grid gap-3" role="group" aria-label={`${g.title} bands`}>
                  {tiers.map((t) => (
                    <div key={t.id} className="grid grid-cols-1 gap-1.5 sm:grid-cols-[84px_minmax(0,1fr)] sm:gap-3">
                      <div className="text-xs text-muted sm:pt-2" title={t.hint}>
                        <span className="font-[550] text-ink-2">{t.label}</span>
                        <span className="sm:block"> {t.range}</span>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {t.bands.map((b) => {
                          const on = g.selected.includes(b);
                          const using = inUse(g.id, b);
                          const info = BAND_INFO[b];
                          return (
                            <Chip
                              key={b}
                              checked={on}
                              onChange={() => onToggle(g.id, b)}
                              title={[`${g.prefix}${b}`, freqLabel(b), info?.name, info?.duplex, using ? "in use now" : ""].filter(Boolean).join(" · ")}
                              className={cn("qm-touch", on !== g.saved.includes(b) && "bg-accent-soft")}
                            >
                              {g.prefix}
                              {b}
                              {using && (
                                <span className="qm-dot ml-0.5" data-tone="good" role="img" aria-label="in use now" />
                              )}
                            </Chip>
                          );
                        })}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Field>
          );
        })}
      </Card>

      {pending && (droppingLive || emptyGroup) && (
        <Callout tone="warn" className="mt-4" title={droppingLive ? "You are removing a band the modem is using now" : `No ${emptyGroup?.title} bands are selected`}>
          {droppingLive
            ? "The link drops when you apply, and comes back on one of the bands that stay allowed."
            : "A network that is switched on needs at least one band, or the modem has nothing to connect on."}
        </Callout>
      )}

      {!pending && !loading && <p className="mt-2 text-xs text-muted">These settings match what the modem is using.</p>}

      <SaveBar
        open={pending}
        message={`${changeCount} unsaved ${changeCount === 1 ? "change" : "changes"}`}
        detail={`${summary}. Applying reconnects the modem; if the link does not return, the previous settings are restored.`}
        onSave={onApply}
        onDiscard={onReload}
        saving={busy === "apply-bands"}
        saveLabel="Apply to modem"
      />
    </div>
  );
}
