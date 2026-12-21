import { useState } from "react";
import { parseLatLonInput } from "@/lib/rf";
import { Fold, TextRow } from "@/pages/rf/radio-ui";
import { parseAlt, type PinnedTower, type TowerCell } from "./tower-geo";

const KEYS = ["rat", "band", "pci", "arfcn", "mcc", "mnc", "gnbId", "cellId"] as const;
const LABELS: Record<(typeof KEYS)[number], string> = {
  rat: "Network type",
  band: "Band",
  pci: "PCI",
  arfcn: "Channel (ARFCN)",
  mcc: "MCC",
  mnc: "MNC",
  gnbId: "gNB or eNB ID",
  cellId: "Cell ID (hex)",
};
const NUMERIC = new Set<string>(["pci", "arfcn", "gnbId"]);

/** Adds a tower, or edits a pinned one. A save replaces the whole record, so it always sends all fields. */
export function TowerEditor({ tower, cell, busy, onSave, onCancel }: {
  /** The tower being edited; absent when pinning a new one. */
  tower?: PinnedTower;
  /** Cell fields to start a new tower with. */
  cell: TowerCell;
  busy: boolean;
  onSave: (t: Omit<PinnedTower, "savedAt">) => void;
  onCancel: () => void;
}) {
  const start = tower ?? cell;
  const [label, setLabel] = useState(tower?.label ?? "");
  const [coords, setCoords] = useState(tower ? `${tower.lat}, ${tower.lon}` : "");
  const [alt, setAlt] = useState(tower?.altM != null ? String(tower.altM) : "");
  const [fields, setFields] = useState(() => Object.fromEntries(KEYS.map((k) => [k, start[k] == null ? "" : String(start[k])])));
  const pos = parseLatLonInput(coords);
  const altM = parseAlt(alt);
  const badNum = (k: string) => NUMERIC.has(k) && fields[k].trim() !== "" && !/^\d{1,15}$/.test(fields[k].trim());

  function submit() {
    if (!pos || altM === undefined) return;
    const num = (k: string) => (fields[k].trim() ? Number(fields[k]) : null);
    const txt = (k: string) => fields[k].trim();
    onSave({
      id: tower?.id ?? `twr-${Date.now()}`,
      label: label.trim(),
      lat: pos.lat,
      lon: pos.lon,
      ...(altM != null ? { altM } : {}),
      rat: txt("rat"),
      band: txt("band"),
      mcc: txt("mcc"),
      mnc: txt("mnc"),
      cellId: txt("cellId"),
      pci: num("pci"),
      arfcn: num("arfcn"),
      gnbId: num("gnbId"),
      source: tower?.source || "manual",
    });
  }

  return (
    <div className="space-y-2.5 rounded-xl border border-rule-strong bg-raised/60 p-3 text-xs">
      <h4 className="font-semibold text-ink">{tower ? `Edit ${tower.label}` : "Pin a tower"}</h4>
      <TextRow label="Tower label" hint="Empty uses the band and PCI" maxLength={64} value={label} onChange={(e) => setLabel(e.target.value)} />
      <TextRow
        label="Tower coordinates"
        hint="Latitude, longitude, or a map link"
        error={coords.trim() && !pos ? "No coordinates found in this text" : undefined}
        value={coords}
        onChange={(e) => setCoords(e.target.value)}
        placeholder="47.6239, -122.3212"
      />
      <TextRow
        label="Tower antenna height (m)"
        hint="Above sea level, measured the same way as the home height"
        error={altM === undefined ? "Enter a number" : undefined}
        inputMode="decimal"
        value={alt}
        onChange={(e) => setAlt(e.target.value)}
      />
      <Fold title="Cell identity" note={[fields.band, fields.pci && `PCI ${fields.pci}`].filter(Boolean).join(" ") || undefined}>
        <p className="text-muted">The gateway uses this to recognise the tower when it serves you.</p>
        <div className="grid grid-cols-2 gap-2">
          {KEYS.map((k) => (
            <TextRow
              key={k}
              label={LABELS[k]}
              value={fields[k]}
              inputMode={NUMERIC.has(k) ? "numeric" : undefined}
              error={badNum(k) ? "Digits only" : undefined}
              onChange={(e) => setFields({ ...fields, [k]: e.target.value })}
            />
          ))}
        </div>
      </Fold>
      <div className="flex justify-end gap-1.5">
        <button type="button" onClick={onCancel} className="og-btn og-btn-sm">
          Cancel
        </button>
        <button type="button" disabled={busy || !pos || altM === undefined || KEYS.some(badNum)} onClick={submit} className="og-btn og-btn-primary og-btn-sm">
          {tower ? "Save tower" : "Pin tower"}
        </button>
      </div>
    </div>
  );
}
