import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Compass, MapPin, Search } from "lucide-react";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner } from "@/components/ui";
import { getTowerFinder, lookupTowerFinder, saveTowerFinder } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { parseLatLonInput } from "@/lib/rf";
import { useToastStore } from "@/stores/toast-store";

export interface TowerFinderResp {
  home?: { lat: number; lon: number; label?: string } | null;
  hasOpencellidKey?: boolean;
  activeTarget?: {
    tower: { id: string; label: string; lat: number; lon: number; band?: string; pci?: number | null };
    bearingDeg: number;
    cardinal: string;
    distanceMeters: number;
    taMeters?: number | null;
    taDeltaMeters?: number | null;
  } | null;
}

interface Props {
  taMeters: number | null;
  compact?: boolean;
  onTargetBearing?: (deg: number | null) => void;
}

function fmtDist(m: number | null | undefined): string {
  if (m == null || !Number.isFinite(m) || m <= 0) return NO_DATA;
  return m >= 1000 ? `${(m / 1000).toFixed(2)} km` : `${Math.round(m)} m`;
}

export function AimSightlineMap({ taMeters, compact = false }: Props) {
  const qc = useQueryClient();
  const [coordsInput, setCoordsInput] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const q = useQuery({
    queryKey: ["tower-finder"],
    queryFn: () => getTowerFinder<TowerFinderResp>(),
    staleTime: 30_000,
  });

  const target = q.data?.activeTarget ?? null;
  const effectiveTa = target?.taMeters ?? taMeters;

  async function onSaveHome() {
    const parsed = parseLatLonInput(coordsInput);
    if (!parsed) {
      useToastStore.getState().push("Invalid coordinates", "error", "Enter lat, lon (e.g. 39.1234, -84.5678).");
      return;
    }
    setBusy("home");
    try {
      await saveTowerFinder({ home: { lat: parsed.lat, lon: parsed.lon, label: "Rooftop" } });
      setCoordsInput("");
      void qc.invalidateQueries({ queryKey: ["tower-finder"] });
      useToastStore.getState().push("Home location saved", "success");
    } catch (e) {
      useToastStore.getState().push("Save home failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onLookup() {
    setBusy("lookup");
    try {
      await lookupTowerFinder({});
      void qc.invalidateQueries({ queryKey: ["tower-finder"] });
      useToastStore.getState().push("Tower lookup completed", "success");
    } catch (e) {
      useToastStore.getState().push("Tower lookup failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const bearingRad = target ? ((target.bearingDeg - 90) * Math.PI) / 180 : -Math.PI / 4;
  const svgH = compact ? 132 : 176;
  const cx = 160;
  const cy = svgH / 2;
  const maxR = Math.min(cx, cy) - 18;
  const tx = cx + Math.cos(bearingRad) * (maxR * 0.82);
  const ty = cy + Math.sin(bearingRad) * (maxR * 0.82);
  const taRatio =
    target && effectiveTa && target.distanceMeters > 0
      ? Math.max(0.2, Math.min(1.05, (effectiveTa / target.distanceMeters) * 0.82))
      : 0.62;

  return (
    <div className="space-y-2">
      {q.error && <QueryErrorBanner title="Tower Finder error" error={q.error} onRetry={() => void q.refetch()} />}

      <div className="rounded-xl border border-rule bg-raised/60 p-2">
        <svg
          viewBox={`0 0 320 ${svgH}`}
          className="block h-auto w-full"
          role="img"
          aria-label="Tower sightline bearing and Timing Advance range ring"
        >
          {/* TA Range Ring */}
          <circle
            cx={cx}
            cy={cy}
            r={maxR * taRatio}
            fill="var(--og-accent-soft)"
            fillOpacity="0.35"
            stroke="var(--og-accent)"
            strokeWidth="1.5"
            strokeDasharray="5 3"
          />
          <circle cx={cx} cy={cy} r={maxR} fill="none" stroke="var(--og-border)" strokeWidth="1" />

          {/* Sightline ray */}
          {target && (
            <>
              <line
                x1={cx}
                y1={cy}
                x2={tx}
                y2={ty}
                stroke="var(--og-good)"
                strokeWidth="2"
                strokeLinecap="round"
              />
              <circle cx={tx} cy={ty} r="5" fill="var(--og-good)" />
            </>
          )}

          {/* Home marker */}
          <circle cx={cx} cy={cy} r="4.5" fill="var(--og-accent)" stroke="var(--og-surface-solid)" strokeWidth="1.5" />

          <text x="10" y="16" fill="var(--og-ink)" fontSize="11" fontWeight="600" fontFamily="var(--og-font-mono)" className="tabular">
            {target ? `${Math.round(target.bearingDeg)}° ${target.cardinal} · ${fmtDist(target.distanceMeters)}` : "No pinned tower"}
          </text>
          <text x="10" y={svgH - 8} fill="var(--og-muted)" fontSize="10.5" fontFamily="var(--og-font-mono)" className="tabular">
            TA Ring: {fmtDist(effectiveTa)}
            {target?.taDeltaMeters != null ? ` (Δ ${Math.round(target.taDeltaMeters)} m)` : ""}
          </text>
        </svg>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-1.5 text-xs">
        <div className="flex items-center gap-1.5">
          <StatusPill tone={q.data?.home ? "good" : "neutral"}>
            <MapPin className="h-3 w-3" aria-hidden />
            {q.data?.home ? `${q.data.home.lat.toFixed(3)}, ${q.data.home.lon.toFixed(3)}` : "Home unset"}
          </StatusPill>
          {target && (
            <StatusPill tone="accent" mono>
              <Compass className="h-3 w-3" aria-hidden />
              {target.tower.label}
            </StatusPill>
          )}
        </div>
        <button
          type="button"
          disabled={busy !== null}
          onClick={() => void onLookup()}
          className="og-btn og-btn-sm"
        >
          <Search className="h-3.5 w-3.5" aria-hidden />
          {busy === "lookup" ? "Looking up…" : "Lookup"}
        </button>
      </div>

      {!compact && (
        <div className="flex items-center gap-2">
          <input
            value={coordsInput}
            onChange={(e) => setCoordsInput(e.target.value)}
            placeholder="Home lat, lon (e.g. 39.123, -84.567)"
            className="og-input font-mono text-xs"
          />
          <button type="button" disabled={busy !== null} onClick={() => void onSaveHome()} className="og-btn og-btn-primary og-btn-sm shrink-0">
            Save Home
          </button>
        </div>
      )}
    </div>
  );
}
