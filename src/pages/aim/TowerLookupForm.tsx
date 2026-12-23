import { useState } from "react";
import { Plus, Search } from "lucide-react";
import { fmtSigned, NO_DATA } from "@/lib/format";
import { Fold, TextRow } from "@/pages/rf/radio-ui";
import { useDistance } from "@/lib/units";
import { parseAlt, type DecodedServingCell, type TowerLookupReq, type TowerLookupResp } from "./tower-geo";

/** Decimal, or hex with a 0x prefix. Null when empty, undefined when it is neither. */
function parseId(text: string): number | null | undefined {
  const t = text.trim();
  if (!t) return null;
  const n = /^(0x[0-9a-f]{1,13}|\d{1,15})$/i.test(t) ? Number(t) : NaN;
  return Number.isSafeInteger(n) ? n : undefined;
}

/** Looks up a cell other than the serving one. Empty fields are taken from the serving cell. */
export function TowerLookupForm({ serving, busy, onLookup }: { serving: DecodedServingCell | null; busy: boolean; onLookup: (req: TowerLookupReq) => void }) {
  const [f, setF] = useState({ mcc: "", mnc: "", tac: "", cellId: "", pci: "", alt: "", rat: "" });
  const tac = parseId(f.tac);
  const cellId = parseId(f.cellId);
  const altM = parseAlt(f.alt);
  const err = {
    mcc: f.mcc && !/^\d{3}$/.test(f.mcc) ? "3 digits" : undefined,
    mnc: f.mnc && !/^\d{2,3}$/.test(f.mnc) ? "2 or 3 digits" : undefined,
    tac: tac === undefined ? "Decimal, or 0x and hex" : undefined,
    cellId: cellId === undefined ? "Decimal, or 0x and hex" : undefined,
    pci: f.pci && (!/^\d+$/.test(f.pci) || Number(f.pci) > 1007) ? "0 to 1007" : undefined,
    alt: altM === undefined ? "Enter a number" : undefined,
  };
  const row = (k: keyof typeof err, label: string, saved: string | number | null | undefined, hint?: string) => (
    <TextRow
      label={label}
      hint={hint}
      value={f[k]}
      error={err[k]}
      placeholder={saved != null && saved !== "" ? String(saved) : undefined}
      onChange={(e) => setF({ ...f, [k]: e.target.value.trim() })}
    />
  );
  const req: TowerLookupReq = {
    ...(f.mcc ? { mcc: f.mcc } : {}),
    ...(f.mnc ? { mnc: f.mnc } : {}),
    ...(tac != null ? { tac } : {}),
    ...(cellId != null ? { cellId } : {}),
    ...(f.pci ? { pci: Number(f.pci) } : {}),
    ...(f.rat ? { rat: f.rat } : {}),
    ...(altM != null ? { towerAltM: altM } : {}),
  };
  return (
    <Fold title="Look up another cell">
      <p className="text-muted">Empty fields use the serving cell, shown in grey.</p>
      <div className="grid grid-cols-2 gap-2">
        <label className="block space-y-1">
          <span className="font-medium text-ink">Network type</span>
          <select value={f.rat} onChange={(e) => setF({ ...f, rat: e.target.value })} className="og-input">
            <option value="">Serving ({serving?.rat || NO_DATA})</option>
            <option value="NR5G">5G</option>
            <option value="LTE">LTE</option>
          </select>
        </label>
        {row("pci", "PCI", serving?.pci)}
        {row("mcc", "MCC", serving?.mcc)}
        {row("mnc", "MNC", serving?.mnc)}
        {row("tac", "TAC", serving?.tacDec)}
        {row("cellId", "Cell ID", serving?.nciDec)}
        {row("alt", "Tower height (m)", null, "Optional, for the tilt")}
      </div>
      <button type="button" disabled={busy || Object.keys(req).length === 0 || Object.values(err).some(Boolean)} onClick={() => onLookup(req)} className="og-btn og-btn-primary w-full">
        <Search className="h-3.5 w-3.5" aria-hidden />
        {busy ? "Looking up…" : "Look up this cell"}
      </button>
    </Fold>
  );
}

export function LookupResult({ res, busy, onPin, onClose }: { res: TowerLookupResp; busy: boolean; onPin: () => void; onClose: () => void }) {
  const fmtDistance = useDistance();
  const found = res.found && res.lat != null && res.lon != null;
  return (
    <div role="status" className={`space-y-2 rounded-xl border px-3 py-2.5 text-xs ${found ? "border-good/40 bg-good-soft/60" : "border-warn/40 bg-warn-soft"}`}>
      {found ? (
        <>
          <div className="font-semibold text-ink">
            Tower found by {res.source || NO_DATA}: <span className="font-mono">{res.lat!.toFixed(5)}, {res.lon!.toFixed(5)}</span>
          </div>
          <div className="text-ink-2">
            {res.accuracyMeters != null ? `Within ${fmtDistance(res.accuracyMeters)}` : "Accuracy not given"} · {fmtDistance(res.distanceMeters)} away · bearing{" "}
            {res.trueNorthBearingDeg != null ? `${Math.round(res.trueNorthBearingDeg)}° ${res.cardinal ?? ""}` : NO_DATA} · tilt{" "}
            {res.elevationTiltDeg != null ? `${fmtSigned(res.elevationTiltDeg, { decimals: 1, plus: true })}°` : NO_DATA}
            {res.taDistanceDeltaM != null ? ` · ${fmtSigned(res.taDistanceDeltaM, { plus: true })} m against timing advance` : ""}
          </div>
        </>
      ) : (
        <>
          <div className="font-semibold text-ink">Tower not found</div>
          <div className="text-ink-2">{res.message || "No provider knows this cell."}</div>
          {res.errors?.map((e) => (
            <div key={e} className="break-words text-bad-ink">{e}</div>
          ))}
        </>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-ink-2">{res.providersTried?.length ? `Asked ${res.providersTried.join(", ")}` : ""}</span>
        <span className="flex gap-1.5">
          <button type="button" onClick={onClose} className="og-btn og-btn-sm">
            Dismiss
          </button>
          {found && (
            <button type="button" disabled={busy} onClick={onPin} className="og-btn og-btn-primary og-btn-sm">
              <Plus className="h-3.5 w-3.5" aria-hidden />
              Pin this tower
            </button>
          )}
        </span>
      </div>
    </div>
  );
}
