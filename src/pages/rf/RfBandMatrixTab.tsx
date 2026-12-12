import { useMemo } from "react";
import type { CellularCapabilities } from "@/lib/api";

const BAND_META: Record<string, string> = {
  "1": "2100 FDD", "2": "1900 FDD", "3": "1800 FDD", "4": "1700 FDD", "5": "850 FDD",
  "7": "2600 FDD", "8": "900 FDD", "12": "700 FDD", "13": "700 FDD", "14": "700 FDD",
  "20": "800 FDD", "25": "1900 FDD", "28": "700 FDD", "30": "2300 FDD", "38": "2600 TDD",
  "40": "2300 TDD", "41": "2500 TDD", "48": "3500 TDD", "66": "1700 FDD", "70": "2000 FDD",
  "71": "600 FDD", "77": "3700 TDD", "78": "3500 TDD", "79": "4700 TDD",
};

const FALLBACK_LTE = ["1", "2", "3", "4", "5", "7", "12", "13", "14", "20", "25", "28", "30", "41", "48", "66", "71"];
const FALLBACK_NR = ["1", "2", "3", "5", "7", "25", "28", "41", "48", "66", "70", "71", "77", "78"];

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
}) {
  const ltePool = useMemo(() => {
    const sup = caps?.supportedLteBands;
    const base = Array.isArray(sup) && sup.length > 0 ? sup.map(String) : FALLBACK_LTE;
    return Array.from(new Set([...base, ...selLte])).sort((a, b) => Number(a) - Number(b));
  }, [caps?.supportedLteBands, selLte]);

  const nrPool = useMemo(() => {
    const sup = caps?.supportedNr5gBands;
    const base = Array.isArray(sup) && sup.length > 0 ? sup.map(String) : FALLBACK_NR;
    return Array.from(new Set([...base, ...selNsa, ...selSa])).sort((a, b) => Number(a) - Number(b));
  }, [caps?.supportedNr5gBands, selNsa, selSa]);

  const toggleBand = (list: string[], setList: (v: string[]) => void, b: string) =>
    setList(list.includes(b) ? list.filter((x) => x !== b) : [...list, b]);

  return (
    <div className="space-y-3">
      {caps && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/50 px-3 py-1.5 text-[11px] text-muted">
          <span className="font-mono text-ink">{caps.manufacturer} {caps.model}</span>
          <span className="font-mono">{ltePool.length} LTE · {nrPool.length} NR5G bands</span>
        </div>
      )}
      <div className="grid grid-cols-3 gap-2">
        <label className="space-y-1 text-xs">
          <span className="text-muted">Network Mode</span>
          <select value={modePref} onChange={(e) => setModePref(e.target.value)} className="og-input">
            <option value="AUTO">AUTO</option>
            <option value="LTE:NR5G">LTE + 5G</option>
            <option value="NR5G">5G Only</option>
            <option value="LTE">LTE Only</option>
          </select>
        </label>
        <label className="space-y-1 text-xs">
          <span className="text-muted">5G Mode</span>
          <select value={nrDisable} onChange={(e) => setNrDisable(e.target.value)} className="og-input">
            <option value="0">SA + NSA</option>
            <option value="1">NSA Only</option>
            <option value="2">SA Only</option>
          </select>
        </label>
        <label className="space-y-1 text-xs">
          <span className="text-muted">Active SIM</span>
          <div className="flex gap-1">
            {(["1", "2"] as const).map((sl) => (
              <button
                key={sl}
                type="button"
                disabled={busy !== null}
                onClick={() => onSwitchSim(sl)}
                className={`og-btn og-btn-sm flex-1 font-mono ${simSlot === sl ? "og-btn-primary" : ""}`}
              >
                #{sl}
              </button>
            ))}
          </div>
        </label>
      </div>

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
                onClick={() => toggleBand(sel, setSel, b)}
                title={BAND_META[b] ? `${pfx}${b} (${BAND_META[b]})` : `${pfx}${b}`}
                className={
                  sel.includes(b)
                    ? "rounded-lg border border-accent bg-accent-soft px-2 py-1 font-mono text-xs font-semibold text-accent-ink"
                    : "rounded-lg border border-rule bg-raised px-2 py-1 font-mono text-xs text-muted hover:text-ink"
                }
              >
                {pfx}{b}
                {BAND_META[b] && <span className="ml-1 text-[9px] opacity-75">{BAND_META[b].split(" ")[0]}</span>}
              </button>
            ))}
          </div>
        </div>
      ))}

      <button
        type="button"
        disabled={busy !== null}
        onClick={onApplyAtomic}
        className="og-btn og-btn-primary w-full"
      >
        {busy === "bands" ? "Applying Atomic Trial…" : "Apply Band Matrix & Mode Trial"}
      </button>
    </div>
  );
}
