import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Crosshair, ExternalLink, KeyRound, Pencil, Plus, Trash2 } from "lucide-react";
import { ScrollTableWrap, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { saveTowerFinder } from "@/lib/api";
import { fmtSigned, NO_DATA } from "@/lib/format";
import { buildCellMapperUrl, cardinalFromDeg } from "@/lib/rf";
import { useToastStore } from "@/stores/toast-store";
import { HomeOriginForm } from "./HomeOriginForm";
import { TowerEditor } from "./TowerEditor";
import { LookupResult, TowerLookupForm } from "./TowerLookupForm";
import {
  elevationTiltDeg,
  forwardAzimuthDeg,
  haversineMeters,
  lookupCell,
  type DecodedServingCell,
  type HomeLocation,
  type PinnedTower,
  type TowerLookupReq,
  type TowerLookupResp,
} from "./tower-geo";
import { useDistance } from "@/lib/units";

/** Sends one PUT /cellular/tower-finder and reports the outcome. True when it was saved. */
export type SaveFinder = (key: string, body: Record<string, unknown>, done: string) => Promise<boolean>;

interface Props {
  home: HomeLocation | null;
  /** Home, or the GNSS position when no home is set. */
  origin: HomeLocation | null;
  hasOpencellidKey: boolean;
  serving: DecodedServingCell | null;
  pinnedTowers: PinnedTower[];
  activeTowerId: string | null;
  onSelectTower: (towerId: string) => void;
  lastLookup: { req: TowerLookupReq; res: TowerLookupResp } | null;
  onClearLookup: () => void;
  busyLookup: boolean;
  onLookup: (req: TowerLookupReq) => void;
}

export function TowerFinderControls({
  home,
  origin,
  hasOpencellidKey,
  serving,
  pinnedTowers,
  activeTowerId,
  onSelectTower,
  lastLookup,
  onClearLookup,
  busyLookup,
  onLookup,
}: Props) {
  const fmtDistance = useDistance();
  const qc = useQueryClient();
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  /** "new", the id of the tower being edited, or closed. */
  const [editor, setEditor] = useState<string | null>(null);
  const editing = pinnedTowers.find((t) => t.id === editor);

  const isNr = (serving?.rat ?? "").toUpperCase().includes("NR");
  const cellMapperHref =
    serving?.cellmapperUrl ||
    (serving?.mcc && serving?.mnc ? buildCellMapperUrl(serving.mcc, serving.mnc, serving.rat, home) : null);

  const save: SaveFinder = async (key, body, done) => {
    setBusy(key);
    try {
      // The answer is the full state, as GET returns it.
      qc.setQueryData(["tower-finder"], await saveTowerFinder(body));
      useToastStore.getState().push(done, "success");
      return true;
    } catch (e) {
      useToastStore.getState().push("The change was not saved", "error", e instanceof Error ? e.message : String(e));
      return false;
    } finally {
      setBusy(null);
    }
  };

  async function saveTower(t: Omit<PinnedTower, "savedAt">, isNew: boolean) {
    const ok = await save("pin", { upsertTower: t }, isNew ? "Tower pinned" : "Tower saved");
    if (ok && isNew) onSelectTower(t.id);
    return ok;
  }

  async function pinLookup() {
    if (!lastLookup) return;
    const { req, res } = lastLookup;
    const cell = lookupCell(req, serving);
    const ok = await saveTower(
      {
        id: `twr-${Date.now()}`,
        label: "",
        ...cell,
        lat: res.lat!,
        lon: res.lon!,
        ...(req.towerAltM != null ? { altM: req.towerAltM } : {}),
        source: res.source || "lookup",
      },
      true
    );
    if (ok) onClearLookup();
  }

  return (
    <div className="space-y-3 border-t border-rule pt-3">
      {/* Decoded Serving Cell ID + CellMapper Deep Link */}
      <div className="rounded-xl border border-rule bg-raised/60 p-2.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-semibold text-ink">
            Serving cell ({serving?.rat || NO_DATA})
          </div>
          {cellMapperHref && (
            <a
              href={cellMapperHref}
              target="_blank"
              rel="noopener noreferrer"
              className="og-btn og-btn-sm"
            >
              <ExternalLink className="h-3.5 w-3.5" aria-hidden />
              CellMapper
            </a>
          )}
        </div>
        <div className="mt-2 grid grid-cols-2 gap-2 font-mono text-[11px] sm:grid-cols-4">
          <div>
            <div className="text-[10px] uppercase text-muted">{isNr ? "gNB ID (24b)" : "eNB ID (20b)"}</div>
            <div className="tabular font-semibold text-ink">
              {isNr ? serving?.gnbId ?? NO_DATA : serving?.enbId ?? NO_DATA}
            </div>
            {/* The carrier picks the length and the phone side is not told. T-Mobile US uses 24 bits. */}
            {isNr && serving?.gnbId22 != null && `${serving.mcc}-${serving.mnc}` !== "310-260" && (
              <div className="tabular text-[10px] text-muted">or {serving.gnbId22} (22b)</div>
            )}
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted">Sector</div>
            <div className="tabular font-semibold text-ink">{serving?.sectorId ?? NO_DATA}</div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted">PLMN / TAC</div>
            <div className="tabular text-ink-2">
              {serving?.mcc && serving?.mnc ? `${serving.mcc}-${serving.mnc}` : NO_DATA} · {serving?.tacDec ?? NO_DATA}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted">Cell ID (hex)</div>
            <div className="tabular truncate text-ink-2">{serving?.cellIdHex || NO_DATA}</div>
          </div>
        </div>
      </div>

      {lastLookup && <LookupResult res={lastLookup.res} busy={busy !== null} onPin={() => void pinLookup()} onClose={onClearLookup} />}
      <TowerLookupForm serving={serving} busy={busyLookup} onLookup={onLookup} />

      <HomeOriginForm home={home} busy={busy} setBusy={setBusy} save={save} />

      <div className="space-y-2">
        <div className="flex items-center justify-between gap-2 text-xs">
          <h3 className="font-semibold text-ink">Pinned towers ({pinnedTowers.length})</h3>
          <button type="button" disabled={busy !== null || editor === "new"} onClick={() => setEditor("new")} className="og-btn og-btn-sm">
            <Plus className="h-3.5 w-3.5" aria-hidden />
            Pin by hand
          </button>
        </div>
        {(editor === "new" || editing) && (
          <TowerEditor
            key={editor}
            tower={editing}
            cell={lookupCell({}, serving)}
            busy={busy !== null}
            onCancel={() => setEditor(null)}
            onSave={(t) => void saveTower(t, !editing).then((ok) => ok && setEditor(null))}
          />
        )}

        <ScrollTableWrap label="Pinned cellular towers">
          <table className="w-full min-w-[480px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-rule bg-raised/80 text-[10px] uppercase tracking-wider text-muted">
                <th className="px-2.5 py-2 font-semibold">Tower</th>
                <th className="px-2.5 py-2 font-semibold">Bearing</th>
                <th className="px-2.5 py-2 font-semibold">Range</th>
                <th className="px-2.5 py-2 font-semibold">Tilt</th>
                <th className="px-2.5 py-2 text-right font-semibold">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-rule">
              {pinnedTowers.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-4 text-center text-muted">
                    No pinned towers yet. Look up the serving cell or pin one by hand.
                  </td>
                </tr>
              ) : (
                pinnedTowers.map((t) => {
                  const isActive = t.id === activeTowerId;
                  const brng = origin ? forwardAzimuthDeg(origin.lat, origin.lon, t.lat, t.lon) : null;
                  const dist = origin ? haversineMeters(origin.lat, origin.lon, t.lat, t.lon) : null;
                  const tilt = dist != null ? elevationTiltDeg(dist, origin?.altM, t.altM) : null;
                  return (
                    <tr key={t.id} className={isActive ? "bg-accent-soft/40" : "hover:bg-fill/40"}>
                      <td className="px-2.5 py-2">
                        <div className="font-semibold text-ink">{t.label}</div>
                        <div className="font-mono text-[10px] text-muted">
                          {t.band ? `${t.band} ` : ""}
                          {t.pci != null ? `PCI ${t.pci} · ` : ""}
                          {t.lat.toFixed(4)}, {t.lon.toFixed(4)}
                        </div>
                      </td>
                      <td className="tabular px-2.5 py-2 font-mono text-ink">
                        {brng != null ? `${Math.round(brng)}° ${cardinalFromDeg(brng)}` : NO_DATA}
                      </td>
                      <td className="tabular px-2.5 py-2 font-mono text-ink-2">{fmtDistance(dist)}</td>
                      <td className="tabular px-2.5 py-2 font-mono text-ink-2">{tilt != null ? `${fmtSigned(tilt, { decimals: 1, plus: true })}°` : NO_DATA}</td>
                      <td className="px-2.5 py-2 text-right">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => onSelectTower(t.id)}
                            className={isActive ? "og-btn og-btn-primary og-btn-sm" : "og-btn og-btn-sm"}
                          >
                            <Crosshair className="h-3 w-3" aria-hidden />
                            {isActive ? "Active" : "Aim"}
                          </button>
                          <button
                            type="button"
                            disabled={busy !== null}
                            onClick={() => setEditor(t.id)}
                            className="og-btn og-btn-sm !px-1.5"
                            aria-label={`Edit tower ${t.label}`}
                          >
                            <Pencil className="h-3.5 w-3.5" aria-hidden />
                          </button>
                          <button
                            type="button"
                            disabled={busy !== null}
                            onClick={() => void save("delete", { deleteTowerId: t.id }, `${t.label} removed`)}
                            className="og-btn og-btn-sm !px-1.5"
                            aria-label={`Delete tower ${t.label}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </ScrollTableWrap>
      </div>
      {/* Optional OpenCelliD API Key */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between text-xs">
          <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
            <KeyRound className="h-3.5 w-3.5 text-accent" aria-hidden />
            OpenCelliD key (optional)
          </span>
          <StatusPill tone={hasOpencellidKey ? "good" : "neutral"}>
            {hasOpencellidKey ? "Configured" : "Using beaconDB"}
          </StatusPill>
        </div>
        <div className="flex items-center gap-1.5">
          <input
            type="password"
            aria-label="OpenCelliD API key"
            value={apiKeyInput}
            onChange={(e) => setApiKeyInput(e.target.value)}
            placeholder={hasOpencellidKey ? "New key to replace…" : "pk.xxxx"}
            className="og-input font-mono text-xs"
          />
          <button type="button" disabled={busy !== null || !apiKeyInput.trim()} onClick={() => void save("key", { opencellidApiKey: apiKeyInput.trim() }, "OpenCelliD key saved").then((ok) => ok && setApiKeyInput(""))} className="og-btn og-btn-sm shrink-0">
            Save key
          </button>
          {hasOpencellidKey && (
            <button type="button" disabled={busy !== null} onClick={() => void save("key", { clearOpencellidKey: true }, "OpenCelliD key cleared")} className="og-btn og-btn-sm shrink-0">
              Clear
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
