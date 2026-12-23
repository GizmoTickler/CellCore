import { useMemo, useState } from "react";
import { Sparkles } from "lucide-react";
import type { CellularCapabilities } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { SimSwitchStrip } from "@/pages/dataplane/SimSwitchStrip";
import { useToastStore } from "@/stores/toast-store";

const BAND_META: Record<string, string> = {
  "1": "2100 FDD", "2": "1900 FDD", "3": "1800 FDD", "4": "1700 FDD", "5": "850 FDD",
  "7": "2600 FDD", "8": "900 FDD", "12": "700 FDD", "13": "700 FDD", "14": "700 FDD",
  "17": "700 FDD", "20": "800 FDD", "25": "1900 FDD", "26": "850 FDD", "28": "700 FDD",
  "30": "2300 FDD", "38": "2600 TDD", "40": "2300 TDD", "41": "2500 TDD", "48": "3500 TDD",
  "66": "1700 FDD", "70": "2000 FDD", "71": "600 FDD", "77": "3700 TDD", "78": "3500 TDD",
  "79": "4700 TDD",
};

const FALLBACK_LTE = ["1", "2", "3", "4", "5", "7", "12", "13", "14", "20", "25", "28", "30", "41", "48", "66", "71"];
const FALLBACK_NR = ["1", "2", "3", "5", "7", "25", "28", "41", "48", "66", "70", "71", "77", "78"];

const MID_TDD_NR = new Set(["41", "77", "78", "79", "48", "38", "40"]);
const LOW_BAND_NR = new Set(["71", "28", "20", "12", "5", "8"]);
const LOW_BAND_LTE = new Set(["12", "13", "17", "20", "28", "71"]);
const SLOW_LOW_NR = new Set(["71", "12", "28"]);
const SLOW_LOW_LTE = new Set(["12", "13", "17", "28", "71"]);

type PresetId = "all" | "mid-tdd-sa" | "low-range" | "no-slow-low";

export function RfBandMatrixTab({
  caps,
  modePref,
  setModePref,
  nrDisable,
  setNrDisable,
  simSlot,
  onSwitchSim,
  selLte,
  setSelLte,
  selNsa,
  setSelNsa,
  selSa,
  setSelSa,
  busy,
  onApplyAtomic,
  onDiscard,
}: {
  caps: CellularCapabilities | undefined;
  modePref: string;
  setModePref: (v: string) => void;
  nrDisable: string;
  setNrDisable: (v: string) => void;
  simSlot: string;
  onSwitchSim: (slot: "1" | "2") => void;
  selLte: string[];
  setSelLte: (v: string[]) => void;
  selNsa: string[];
  setSelNsa: (v: string[]) => void;
  selSa: string[];
  setSelSa: (v: string[]) => void;
  busy: string | null;
  onApplyAtomic: () => void;
  /** Present while there are unapplied edits. */
  onDiscard?: () => void;
}) {
  const [simAsked, setSimAsked] = useState<"1" | "2" | null>(null);
  const hwLte = useMemo(() => {
    const sup = caps?.supportedLteBands;
    return (Array.isArray(sup) && sup.length > 0 ? sup.map(String) : FALLBACK_LTE)
      .sort((a, b) => Number(a) - Number(b));
  }, [caps?.supportedLteBands]);

  const hwNr = useMemo(() => {
    const sup = caps?.supportedNr5gBands;
    return (Array.isArray(sup) && sup.length > 0 ? sup.map(String) : FALLBACK_NR)
      .sort((a, b) => Number(a) - Number(b));
  }, [caps?.supportedNr5gBands]);

  const ltePool = useMemo(
    () => Array.from(new Set([...hwLte, ...selLte])).sort((a, b) => Number(a) - Number(b)),
    [hwLte, selLte]
  );

  const nrPool = useMemo(
    () => Array.from(new Set([...hwNr, ...selNsa, ...selSa])).sort((a, b) => Number(a) - Number(b)),
    [hwNr, selNsa, selSa]
  );

  const toggleBand = (list: string[], setList: (v: string[]) => void, b: string) =>
    setList(list.includes(b) ? list.filter((x) => x !== b) : [...list, b]);

  function applyPreset(id: PresetId) {
    const push = useToastStore.getState().push;
    if (id === "all") {
      setSelLte(hwLte);
      setSelNsa(hwNr);
      setSelSa(hwNr);
      setModePref("AUTO");
      setNrDisable("0");
      push("Preset staged: All Supported", "info", `${hwLte.length} LTE · ${hwNr.length} NR5G bands (AUTO). Apply to commit trial.`);
      return;
    }
    if (id === "mid-tdd-sa") {
      const midNr = hwNr.filter((b) => MID_TDD_NR.has(b));
      if (midNr.length === 0) {
        push("No supported Mid-Band TDD NR bands", "error", "Hardware capabilities report no n38/n40/n41/n48/n77/n78/n79.");
        return;
      }
      setSelSa(midNr);
      setSelNsa(midNr);
      setModePref("NR5G");
      setNrDisable("2");
      push("Preset staged: 5G SA Mid-Band TDD", "info", `Selected ${midNr.map((b) => `n${b}`).join(", ")} (5G SA Only).`);
      return;
    }
    if (id === "low-range") {
      const lowNr = hwNr.filter((b) => LOW_BAND_NR.has(b));
      const lowLte = hwLte.filter((b) => LOW_BAND_LTE.has(b));
      const nextNr = lowNr.length > 0 ? lowNr : hwNr;
      const nextLte = lowLte.length > 0 ? lowLte : hwLte;
      setSelSa(nextNr);
      setSelNsa(nextNr);
      setSelLte(nextLte);
      setModePref("LTE:NR5G");
      setNrDisable("0");
      push(
        "Preset staged: Low-Band Long-Range",
        "info",
        `${nextNr.map((b) => `n${b}`).join(", ")} + ${nextLte.map((b) => `B${b}`).join(", ")}`
      );
      return;
    }
    // Remove Slow Low-Band
    const fastNr = hwNr.filter((b) => !SLOW_LOW_NR.has(b));
    const fastLte = hwLte.filter((b) => !SLOW_LOW_LTE.has(b));
    setSelSa(fastNr.length > 0 ? fastNr : hwNr);
    setSelNsa(fastNr.length > 0 ? fastNr : hwNr);
    setSelLte(fastLte.length > 0 ? fastLte : hwLte);
    setModePref("LTE:NR5G");
    setNrDisable("0");
    push(
      "Preset staged: Remove Slow Low-Band",
      "info",
      `Excluded n12/n28/n71 & B12/B13/B17/B28/B71 (${fastNr.length} NR · ${fastLte.length} LTE retained).`
    );
  }

  return (
    <div className="space-y-3">
      {caps && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/50 px-3 py-1.5 text-[11px] text-muted">
          <span className="font-mono text-ink">{caps.manufacturer} {caps.model}</span>
          {caps.supportedLteBands?.length || caps.supportedNr5gBands?.length ? (
            <span className="font-mono">{hwLte.length} LTE · {hwNr.length} NR5G hardware bands</span>
          ) : (
            <span className="text-warn-ink">The modem has not reported its bands yet; these are common ones it may refuse</span>
          )}
        </div>
      )}

      {/* One-Click Hardware-Filtered Band Presets */}
      <div className="space-y-1.5 rounded-xl border border-rule bg-raised/60 p-2.5">
        <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-[0.04em] text-muted">
          <Sparkles className="h-3.5 w-3.5 text-accent" aria-hidden />
          One-Click Band Presets (Filtered to QMI_DMS Capabilities)
        </div>
        <div className="flex flex-wrap gap-1.5">
          {(
            [
              ["all", "All Supported"],
              ["mid-tdd-sa", "5G SA Mid-Band TDD"],
              ["low-range", "Low-Band Long-Range"],
              ["no-slow-low", "Remove Slow Low-Band"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              disabled={busy !== null}
              onClick={() => applyPreset(id)}
              className="og-btn og-btn-sm"
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
        <label className="space-y-1 text-xs">
          <span className="text-muted">Network Mode</span>
          <select value={modePref} onChange={(e) => setModePref(e.target.value)} className="og-input">
            {!modePref && <option value="" disabled>{NO_DATA}</option>}
            {modePref && !["AUTO", "LTE:NR5G", "NR5G", "LTE"].includes(modePref) && (
              <option value={modePref} disabled>As set on the modem: {modePref}</option>
            )}
            <option value="AUTO">Automatic</option>
            <option value="LTE:NR5G">LTE + 5G</option>
            <option value="NR5G">5G Only</option>
            <option value="LTE">LTE Only</option>
          </select>
        </label>
        <label className="space-y-1 text-xs">
          <span className="text-muted">5G Mode</span>
          <select value={nrDisable} onChange={(e) => setNrDisable(e.target.value)} className="og-input">
            {!nrDisable && <option value="" disabled>{NO_DATA}</option>}
            <option value="0">SA + NSA</option>
            <option value="1">NSA Only</option>
            <option value="2">SA Only</option>
          </select>
        </label>
        <div className="space-y-1 text-xs">
          <span className="block text-muted">Active SIM</span>
          <div className="flex gap-1">
            {(["1", "2"] as const).map((sl) => (
              <button
                key={sl}
                type="button"
                disabled={busy !== null}
                aria-pressed={simSlot === sl}
                aria-label={`Switch to SIM ${sl}`}
                onClick={() => setSimAsked(sl === simSlot ? null : sl)}
                className={`og-btn og-btn-sm flex-1 font-mono ${simSlot === sl ? "og-btn-primary" : ""}`}
              >
                #{sl}
              </button>
            ))}
          </div>
        </div>
      </div>
      {simAsked && (
        <SimSwitchStrip
          slot={Number(simAsked)}
          busy={busy !== null}
          onConfirm={() => { setSimAsked(null); onSwitchSim(simAsked); }}
          onCancel={() => setSimAsked(null)}
        />
      )}

      {(
        [
          ["NR5G-SA", "n", nrPool, selSa, setSelSa],
          ["NR5G-NSA", "n", nrPool, selNsa, setSelNsa],
          ["LTE", "B", ltePool, selLte, setSelLte],
        ] as const
      ).map(([label, pfx, pool, sel, setSel]) => (
        <div key={label} className="space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-ink">{label}</span>
            <span className="font-mono text-[11px] text-muted">{sel.length} selected</span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {pool.map((b) => (
              <button
                key={b}
                type="button"
                aria-pressed={sel.includes(b)}
                disabled={busy !== null}
                onClick={() => toggleBand(sel, setSel, b)}
                title={BAND_META[b] ? `${pfx}${b} (${BAND_META[b]})` : `${pfx}${b}`}
                className={
                  sel.includes(b)
                    ? "rounded-lg border border-accent bg-accent-soft px-2 py-1 font-mono text-xs font-semibold text-accent-ink"
                    : "rounded-lg border border-rule bg-raised px-2 py-1 font-mono text-xs text-muted hover:text-ink"
                }
              >
                {pfx}{b}
                {BAND_META[b] && <span className="ml-1 text-[10px]">{BAND_META[b].split(" ")[0]}</span>}
              </button>
            ))}
          </div>
        </div>
      ))}

      <div className="flex gap-2">
        {onDiscard && (
          <button type="button" disabled={busy !== null} onClick={onDiscard} className="og-btn">
            Discard
          </button>
        )}
        <button type="button" disabled={busy !== null || !onDiscard} onClick={onApplyAtomic} className="og-btn og-btn-primary flex-1">
          {busy === "bands" ? "Applying…" : "Start band and mode trial"}
        </button>
      </div>
    </div>
  );
}
