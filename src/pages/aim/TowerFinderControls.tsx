import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  Crosshair,
  ExternalLink,
  KeyRound,
  LocateFixed,
  Plus,
  Satellite,
  Trash2,
} from "lucide-react";
import { ScrollTableWrap, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { getGnssStatus, saveTowerFinder, setGnssConfig } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { buildCellMapperUrl, cardinalFromDeg, parseLatLonInput } from "@/lib/rf";
import { useToastStore } from "@/stores/toast-store";
import {
  fmtDistance,
  forwardAzimuthDeg,
  haversineMeters,
  type DecodedServingCell,
  type HomeLocation,
  type PinnedTower,
  type TowerLookupResp,
} from "./tower-geo";

interface Props {
  home: HomeLocation | null;
  hasOpencellidKey: boolean;
  serving: DecodedServingCell | null;
  pinnedTowers: PinnedTower[];
  activeTowerId: string | null;
  onSelectTower: (towerId: string) => void;
  lastLookup: TowerLookupResp | null;
  onClearLookup: () => void;
}

export function TowerFinderControls({
  home,
  hasOpencellidKey,
  serving,
  pinnedTowers,
  activeTowerId,
  onSelectTower,
  lastLookup,
  onClearLookup,
}: Props) {
  const qc = useQueryClient();
  const [coordsInput, setCoordsInput] = useState("");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [pinLabel, setPinLabel] = useState("");
  const [pinCoords, setPinCoords] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const isNr = (serving?.rat ?? "").toUpperCase().includes("NR");
  const cellMapperHref =
    serving?.cellmapperUrl ||
    (serving?.mcc && serving?.mnc ? buildCellMapperUrl(serving.mcc, serving.mnc, serving.rat, home) : null);

  async function saveHomeCoords(lat: number, lon: number, label: string, altM?: number | null) {
    setBusy("home");
    try {
      await saveTowerFinder({
        home: { lat, lon, label, ...(altM != null && Number.isFinite(altM) ? { altM } : {}) },
      });
      setCoordsInput("");
      void qc.invalidateQueries({ queryKey: ["tower-finder"] });
      useToastStore.getState().push("Home coordinates saved", "success", `${lat.toFixed(5)}, ${lon.toFixed(5)} (${label})`);
    } catch (e) {
      useToastStore.getState().push("Save home failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onSaveManualHome() {
    const parsed = parseLatLonInput(coordsInput);
    if (!parsed) {
      useToastStore.getState().push("Invalid coordinates", "error", "Enter lat, lon or paste a Google Maps / CellMapper URL.");
      return;
    }
    await saveHomeCoords(parsed.lat, parsed.lon, "Rooftop");
  }

  async function onUseGnssFix() {
    setBusy("gnss");
    try {
      let gnss = await getGnssStatus();
      if (gnss.redacted) {
        useToastStore.getState().push("GNSS coordinates redacted", "info", "Sign in with full access to sync GNSS fix.");
        return;
      }
      const wasEnabled = Boolean(gnss.enabled);
      if (!wasEnabled && gnss.latitude == null) {
        gnss = await setGnssConfig({ enabled: true, autoSyncOrigin: Boolean(gnss.autoSyncOrigin) });
        qc.setQueryData(["cellular-gnss"], gnss);
        for (let i = 0; i < 2 && gnss.latitude == null; i += 1) {
          await new Promise((r) => window.setTimeout(r, 2_000));
          gnss = await getGnssStatus();
          qc.setQueryData(["cellular-gnss"], gnss);
        }
      }
      if (gnss.latitude == null || gnss.longitude == null) {
        const vis = gnss.satellitesVisible ?? 0;
        if (!wasEnabled && vis === 0) {
          const reverted = await setGnssConfig({ enabled: false, autoSyncOrigin: Boolean(gnss.autoSyncOrigin) });
          qc.setQueryData(["cellular-gnss"], reverted);
        }
        useToastStore.getState().push(
          vis > 0 ? `Acquiring GNSS (${vis} sat visible)` : "0 satellites on ANT_GNSS",
          "info",
          vis > 0
            ? "QMI_LOC is active — wait ~15–30s for a 2D/3D lock and tap again, or check the GNSS tab."
            : "No GPS signal on dedicated 5th ANT_GNSS port (returned to standby). Tap Browser GPS on mobile."
        );
        return;
      }
      await saveHomeCoords(gnss.latitude, gnss.longitude, "QMI_LOC GNSS", gnss.altitudeWrtEllipsoidM ?? null);
    } catch (e) {
      useToastStore.getState().push("GNSS read failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  function onUseBrowserGps() {
    if (typeof navigator === "undefined" || !navigator.geolocation) {
      useToastStore.getState().push("Browser GPS unavailable", "error", "Geolocation API is not supported in this browser.");
      return;
    }
    setBusy("gps");
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        void saveHomeCoords(pos.coords.latitude, pos.coords.longitude, "Browser GPS", pos.coords.altitude);
      },
      (err) => {
        setBusy(null);
        useToastStore.getState().push("Browser GPS failed", "error", err.message || "Permission denied or HTTPS required.");
      },
      { enableHighAccuracy: true, timeout: 10_000, maximumAge: 30_000 }
    );
  }

  async function onSaveApiKey() {
    const trimmed = apiKeyInput.trim();
    if (!trimmed) {
      useToastStore.getState().push("Enter an OpenCelliD API key", "error");
      return;
    }
    setBusy("key");
    try {
      await saveTowerFinder({ opencellidApiKey: trimmed });
      setApiKeyInput("");
      void qc.invalidateQueries({ queryKey: ["tower-finder"] });
      useToastStore.getState().push("OpenCelliD API key saved", "success");
    } catch (e) {
      useToastStore.getState().push("Save API key failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onClearApiKey() {
    setBusy("key");
    try {
      await saveTowerFinder({ clearOpencellidKey: true });
      void qc.invalidateQueries({ queryKey: ["tower-finder"] });
      useToastStore.getState().push("OpenCelliD API key cleared", "info");
    } catch (e) {
      useToastStore.getState().push("Clear API key failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function upsertTower(lat: number, lon: number, label: string, source: string) {
    setBusy("pin");
    try {
      const id = `twr-${Date.now()}`;
      await saveTowerFinder({
        upsertTower: {
          id,
          label: label.trim() || (serving?.pci != null ? `${serving.band || serving.rat} PCI ${serving.pci}` : "Pinned Tower"),
          mcc: serving?.mcc ?? "",
          mnc: serving?.mnc ?? "",
          rat: serving?.rat ?? "",
          pci: serving?.pci ?? null,
          gnbId: serving?.gnbId ?? serving?.enbId ?? null,
          cellId: serving?.cellIdHex ?? "",
          band: serving?.band ?? "",
          arfcn: serving?.arfcn ?? null,
          lat,
          lon,
          source,
        },
      });
      setPinLabel("");
      setPinCoords("");
      onClearLookup();
      onSelectTower(id);
      void qc.invalidateQueries({ queryKey: ["tower-finder"] });
      useToastStore.getState().push("Tower pinned to Sightline", "success");
    } catch (e) {
      useToastStore.getState().push("Pin tower failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onAddManualPin() {
    const parsed = parseLatLonInput(pinCoords);
    if (!parsed) {
      useToastStore.getState().push("Invalid tower coordinates", "error", "Enter lat, lon or a Google Maps / CellMapper URL.");
      return;
    }
    await upsertTower(parsed.lat, parsed.lon, pinLabel, "manual");
  }

  async function onDeleteTower(id: string) {
    setBusy(`del-${id}`);
    try {
      await saveTowerFinder({ deleteTowerId: id });
      void qc.invalidateQueries({ queryKey: ["tower-finder"] });
      useToastStore.getState().push("Pinned tower removed", "info");
    } catch (e) {
      useToastStore.getState().push("Delete tower failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-3 border-t border-rule pt-3">
      {/* Decoded Serving Cell ID + CellMapper Deep Link */}
      <div className="rounded-xl border border-rule bg-raised/60 p-2.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-semibold text-ink">
            Decoded Serving Cell ({serving?.rat || "No Service"})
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
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted">Sector ID</div>
            <div className="tabular font-semibold text-ink">{serving?.sectorId ?? NO_DATA}</div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted">PLMN / TAC</div>
            <div className="tabular text-ink-2">
              {serving?.mcc && serving?.mnc ? `${serving.mcc}-${serving.mnc}` : NO_DATA} · {serving?.tacDec ?? NO_DATA}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted">Cell ID (Hex)</div>
            <div className="tabular truncate text-ink-2">{serving?.cellIdHex || NO_DATA}</div>
          </div>
        </div>
      </div>

      {/* Lookup Hit Pin Prompt */}
      {lastLookup?.found && lastLookup.lat != null && lastLookup.lon != null && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-good/40 bg-good-soft/60 px-3 py-2 text-xs">
          <div className="font-mono text-[11px] text-good-ink">
            Found via <strong className="text-ink">{lastLookup.source || "database"}</strong>:{" "}
            {lastLookup.lat.toFixed(5)}, {lastLookup.lon.toFixed(5)}
            {lastLookup.accuracyMeters != null ? ` (±${Math.round(lastLookup.accuracyMeters)} m)` : ""}
          </div>
          <button
            type="button"
            disabled={busy !== null}
            onClick={() =>
              void upsertTower(
                lastLookup.lat!,
                lastLookup.lon!,
                serving?.pci != null ? `${serving.band || serving.rat} PCI ${serving.pci}` : "Discovered Tower",
                lastLookup.source || "lookup"
              )
            }
            className="og-btn og-btn-primary og-btn-sm"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden />
            Pin Discovered Tower
          </button>
        </div>
      )}

      {/* Home Origin Coordinates */}
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center justify-between gap-1.5 text-xs">
          <div className="flex items-center gap-1.5">
            <span className="font-semibold text-ink">Home Coordinates</span>
            <StatusPill tone={home ? "good" : "neutral"} mono>
              {home ? `${home.lat.toFixed(4)}, ${home.lon.toFixed(4)}` : "Not set"}
            </StatusPill>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button type="button" disabled={busy !== null} onClick={onUseBrowserGps} className="og-btn og-btn-sm">
              <LocateFixed className="h-3.5 w-3.5" aria-hidden />
              {busy === "gps" ? "Locating…" : "Browser GPS"}
            </button>
            <button type="button" disabled={busy !== null} onClick={() => void onUseGnssFix()} className="og-btn og-btn-sm">
              <Satellite className="h-3.5 w-3.5" aria-hidden />
              {busy === "gnss" ? "Sampling…" : "QMI_LOC GNSS"}
            </button>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <input
            aria-label="Home latitude and longitude or map URL"
            value={coordsInput}
            onChange={(e) => setCoordsInput(e.target.value)}
            placeholder="lat, lon or Maps URL"
            className="og-input font-mono text-xs"
          />
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void onSaveManualHome()}
            className="og-btn og-btn-primary og-btn-sm shrink-0"
          >
            Save Home
          </button>
        </div>
      </div>

      {/* Optional OpenCelliD API Key */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between text-xs">
          <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
            <KeyRound className="h-3.5 w-3.5 text-accent" aria-hidden />
            OpenCelliD API Key (Optional)
          </span>
          <StatusPill tone={hasOpencellidKey ? "good" : "neutral"}>
            {hasOpencellidKey ? "Configured" : "beaconDB Fallback"}
          </StatusPill>
        </div>
        <div className="flex items-center gap-1.5">
          <input
            type="password"
            aria-label="OpenCelliD API key"
            value={apiKeyInput}
            onChange={(e) => setApiKeyInput(e.target.value)}
            placeholder={hasOpencellidKey ? "New key to replace…" : "pk.xxxx (mode 0600)"}
            className="og-input font-mono text-xs"
          />
          <button type="button" disabled={busy !== null} onClick={() => void onSaveApiKey()} className="og-btn og-btn-sm shrink-0">
            Save Key
          </button>
          {hasOpencellidKey && (
            <button type="button" disabled={busy !== null} onClick={() => void onClearApiKey()} className="og-btn og-btn-sm shrink-0">
              Clear
            </button>
          )}
        </div>
      </div>

      {/* Multi-Tower Pin Table & Manual Pin Form */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5 text-xs">
          <span className="shrink-0 font-semibold text-ink">Pinned Towers ({pinnedTowers.length})</span>
          <span className="text-[11px] text-muted">Tap Aim to lock bearing on Polar Compass</span>
        </div>

        <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)_auto]">
          <input
            aria-label="New tower label"
            value={pinLabel}
            onChange={(e) => setPinLabel(e.target.value)}
            placeholder="Label (e.g. North Ridge n41)"
            className="og-input text-xs"
          />
          <input
            aria-label="New tower coordinates or map URL"
            value={pinCoords}
            onChange={(e) => setPinCoords(e.target.value)}
            placeholder="Tower lat, lon or URL"
            className="og-input font-mono text-xs"
          />
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void onAddManualPin()}
            className="og-btn og-btn-sm shrink-0"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden />
            Pin
          </button>
        </div>

        <ScrollTableWrap label="Pinned cellular towers">
          <table className="w-full min-w-[460px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-rule bg-raised/80 text-[10px] uppercase tracking-wider text-muted">
                <th className="px-2.5 py-2 font-semibold">Tower</th>
                <th className="px-2.5 py-2 font-semibold">Bearing</th>
                <th className="px-2.5 py-2 font-semibold">Range</th>
                <th className="px-2.5 py-2 text-right font-semibold">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-rule">
              {pinnedTowers.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-3 py-4 text-center text-muted">
                    No pinned towers yet. Run Lookup or pin tower coordinates above.
                  </td>
                </tr>
              ) : (
                pinnedTowers.map((t) => {
                  const isActive = t.id === activeTowerId;
                  const brng = home ? forwardAzimuthDeg(home.lat, home.lon, t.lat, t.lon) : null;
                  const dist = home ? haversineMeters(home.lat, home.lon, t.lat, t.lon) : null;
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
                            onClick={() => void onDeleteTower(t.id)}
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
    </div>
  );
}
