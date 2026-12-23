import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { LocateFixed, Satellite } from "lucide-react";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { getGnssStatus, setGnssConfig } from "@/lib/api";
import { parseLatLonInput } from "@/lib/rf";
import { ArmButton, TextRow } from "@/pages/rf/radio-ui";
import { useToastStore } from "@/stores/toast-store";
import { parseAlt, type HomeLocation } from "./tower-geo";
import type { SaveFinder } from "./TowerFinderControls";

interface HomeDraft {
  coords?: string;
  alt?: string;
  label?: string;
}

/** Where the antenna stands. Typed by hand, or taken from the modem's GNSS or the phone. */
export function HomeOriginForm({ home, busy, setBusy, save }: { home: HomeLocation | null; busy: string | null; setBusy: (b: string | null) => void; save: SaveFinder }) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [draft, setDraft] = useState<HomeDraft>({});
  const coords = draft.coords ?? (home ? `${home.lat}, ${home.lon}` : "");
  const alt = draft.alt ?? (home?.altM != null ? String(home.altM) : "");
  const label = draft.label ?? home?.label ?? "";
  const pos = parseLatLonInput(coords);
  const altM = parseAlt(alt);
  const dirty = Object.keys(draft).length > 0;

  async function saveHome(next: HomeLocation) {
    const body = { lat: next.lat, lon: next.lon, label: next.label ?? "", ...(next.altM != null ? { altM: next.altM } : {}) };
    if (await save("home", { home: body }, "Home position saved")) setDraft({});
  }

  async function onUseGnss() {
    setBusy("gnss");
    let fix: { lat: number; lon: number; altM: number | null } | null = null;
    try {
      let gnss = await getGnssStatus();
      if (gnss.redacted) {
        push("GNSS position hidden", "info", "This sign-in may not read the position.");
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
          qc.setQueryData(["cellular-gnss"], await setGnssConfig({ enabled: false, autoSyncOrigin: Boolean(gnss.autoSyncOrigin) }));
        }
        push(
          vis > 0 ? `Looking for a position (${vis} satellites visible)` : "No satellites visible",
          "info",
          vis > 0 ? "Wait 15 to 30 seconds and try again." : "Check the GNSS antenna, or use this device's position."
        );
        return;
      }
      fix = { lat: gnss.latitude, lon: gnss.longitude, altM: gnss.altitudeMslM ?? altM ?? null };
    } catch (e) {
      push("GNSS could not be read", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
    if (fix) await saveHome({ ...fix, label: "QMI_LOC GNSS" });
  }

  function onUseDevice() {
    if (!navigator.geolocation) {
      push("This browser has no location service", "error");
      return;
    }
    setBusy("gps");
    navigator.geolocation.getCurrentPosition(
      // The browser's height is not above sea level, so the typed one stays.
      (p) => void saveHome({ lat: p.coords.latitude, lon: p.coords.longitude, label: "Browser GPS", altM: altM ?? null }),
      (err) => {
        setBusy(null);
        push("The device position could not be read", "error", err.message || "Allow location access and use HTTPS.");
      },
      { enableHighAccuracy: true, timeout: 10_000, maximumAge: 30_000 }
    );
  }

  return (
    <div className="space-y-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-1.5">
        <div className="flex items-center gap-1.5">
          <h3 className="font-semibold text-ink">Home position</h3>
          {!home && <StatusPill>Not set</StatusPill>}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button type="button" disabled={busy !== null} onClick={onUseDevice} className="og-btn og-btn-sm">
            <LocateFixed className="h-3.5 w-3.5" aria-hidden />
            {busy === "gps" ? "Locating…" : "This device"}
          </button>
          <button type="button" disabled={busy !== null} onClick={() => void onUseGnss()} className="og-btn og-btn-sm">
            <Satellite className="h-3.5 w-3.5" aria-hidden />
            {busy === "gnss" ? "Reading…" : "Modem GNSS"}
          </button>
        </div>
      </div>
      <TextRow
        label="Home coordinates"
        hint="Latitude, longitude, or a map link"
        error={draft.coords?.trim() && !pos ? "No coordinates found in this text" : undefined}
        value={coords}
        onChange={(e) => setDraft({ ...draft, coords: e.target.value })}
        placeholder="47.6101, -122.3344"
      />
      <div className="grid grid-cols-2 gap-2">
        <TextRow
          label="Antenna height (m)"
          hint="Above sea level, for the tilt"
          error={altM === undefined ? "Enter a number" : undefined}
          inputMode="decimal"
          value={alt}
          onChange={(e) => setDraft({ ...draft, alt: e.target.value })}
        />
        <TextRow label="Home label" maxLength={64} value={label} onChange={(e) => setDraft({ ...draft, label: e.target.value })} />
      </div>
      <div className="flex flex-wrap justify-end gap-1.5">
        {home && (
          <ArmButton
            label="Clear home"
            confirmLabel="Clear it"
            disabled={busy !== null}
            onConfirm={() => void save("home", { clearHome: true }, "Home and the synced GNSS position are cleared").then((ok) => ok && setDraft({}))}
          />
        )}
        <button
          type="button"
          disabled={busy !== null || !dirty || !pos || altM === undefined}
          onClick={() => pos && altM !== undefined && void saveHome({ ...pos, label, altM })}
          className="og-btn og-btn-primary og-btn-sm"
        >
          {busy === "home" ? "Saving…" : "Save home"}
        </button>
      </div>
    </div>
  );
}
