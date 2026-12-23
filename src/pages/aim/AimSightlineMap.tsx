import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Compass, MapPin, Search } from "lucide-react";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner } from "@/components/ui";
import { getTowerFinder, lookupTowerFinder } from "@/lib/api";
import { fmtSigned, NO_DATA } from "@/lib/format";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import {
  buildTargetFromTower,
  decodeServingFallback,
  type HomeLocation,
  type TowerFinderResp,
  type TowerLookupReq,
  type TowerLookupResp,
} from "./tower-geo";
import { useDistance } from "@/lib/units";
import { TowerFinderControls } from "./TowerFinderControls";

export type { TowerFinderResp } from "./tower-geo";

type LastLookup = { req: TowerLookupReq; res: TowerLookupResp };
const LOOKUP_KEY = ["tower-lookup-last"];

interface Props {
  taMeters: number | null;
  compact?: boolean;
  selectedTowerId?: string | null;
  onSelectTower?: (towerId: string) => void;
  onTargetBearing?: (deg: number | null, label?: string | null) => void;
}

export function AimSightlineMap({
  taMeters,
  compact = false,
  selectedTowerId,
  onSelectTower,
  onTargetBearing,
}: Props) {
  const fmtDistance = useDistance();
  const modemServing = useWsStore((s) => s.modem?.serving ?? null);
  const [localSelectedId, setLocalSelectedId] = useState<string | null>(null);
  // Shared by the cockpit's map and the tower tools, so a tower found in one can be pinned in the other.
  const qc = useQueryClient();
  const { data: lastLookup = null } = useQuery<LastLookup | null>({
    queryKey: LOOKUP_KEY,
    queryFn: () => qc.getQueryData<LastLookup>(LOOKUP_KEY) ?? null,
    staleTime: Infinity,
  });
  const setLastLookup = (v: LastLookup | null) => qc.setQueryData(LOOKUP_KEY, v);
  const [busyLookup, setBusyLookup] = useState(false);

  const q = useQuery({
    queryKey: ["tower-finder"],
    queryFn: () => getTowerFinder<TowerFinderResp>(),
    staleTime: 30_000,
  });

  const home = q.data?.home ?? null;
  // As the daemon resolves it: home, with the GNSS height when home has none; else the GNSS origin.
  const gnss = q.data?.gnssOrigin;
  const origin = useMemo<HomeLocation | null>(
    () => (home ? { ...home, altM: home.altM ?? gnss?.altM } : gnss ? { lat: gnss.lat, lon: gnss.lon, altM: gnss.altM, label: "GNSS" } : null),
    [home, gnss]
  );
  const pinnedTowers = useMemo(() => q.data?.pinnedTowers ?? [], [q.data?.pinnedTowers]);
  const effectiveSelectedId = selectedTowerId ?? localSelectedId;

  const target = useMemo(() => {
    if (effectiveSelectedId) {
      const picked = pinnedTowers.find((t) => t.id === effectiveSelectedId);
      if (picked) {
        const computed = buildTargetFromTower(origin, picked, taMeters);
        if (computed) return computed;
      }
    }
    return q.data?.activeTarget ?? buildTargetFromTower(origin, pinnedTowers[0], taMeters);
  }, [effectiveSelectedId, pinnedTowers, origin, taMeters, q.data?.activeTarget]);

  const serving = useMemo(
    () => q.data?.serving ?? decodeServingFallback(modemServing, taMeters, home),
    [q.data?.serving, modemServing, taMeters, home]
  );

  useEffect(() => {
    if (!onTargetBearing) return;
    const deg = target ? (target.trueNorthBearingDeg ?? target.bearingDeg) : null;
    onTargetBearing(deg, target?.tower.label ?? null);
  }, [onTargetBearing, target]);

  function handleSelectTower(id: string) {
    setLocalSelectedId(id);
    onSelectTower?.(id);
  }

  async function onLookup(req: TowerLookupReq = {}) {
    setBusyLookup(true);
    try {
      const res = (await lookupTowerFinder({ ...req })) as TowerLookupResp;
      setLastLookup({ req, res });
      if (compact) {
        useToastStore.getState().push(res.found ? "Tower found" : "Tower not found", res.found ? "success" : "info", res.found ? "Open the tower tools to pin it." : res.message);
      }
    } catch (e) {
      useToastStore.getState().push("Tower lookup failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyLookup(false);
    }
  }

  const effectiveTa = target?.taMeters ?? taMeters;
  const bearingDeg = target ? (target.trueNorthBearingDeg ?? target.bearingDeg) : null;
  const bearingRad = bearingDeg != null ? ((bearingDeg - 90) * Math.PI) / 180 : -Math.PI / 4;
  const svgH = compact ? 132 : 172;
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
    <div className="space-y-2.5">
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

          <text
            x="10"
            y="16"
            fill="var(--og-ink)"
            fontSize="11"
            fontWeight="600"
            fontFamily="var(--og-font-mono)"
            className="tabular"
          >
            {target && bearingDeg != null
              ? `${Math.round(bearingDeg)}° ${target.cardinal} · ${fmtDistance(target.distanceMeters)}`
              : "No pinned tower"}
          </text>
          <text
            x="10"
            y={svgH - 8}
            fill="var(--og-muted)"
            fontSize="10.5"
            fontFamily="var(--og-font-mono)"
            className="tabular"
          >
            TA Ring: {fmtDistance(effectiveTa)}
            {target?.taDeltaMeters != null ? ` (Δ ${Math.round(target.taDeltaMeters)} m)` : ""}
          </text>
        </svg>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-1.5 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusPill tone={origin ? "good" : "neutral"}>
            <MapPin className="h-3 w-3" aria-hidden />
            {origin ? `${origin.lat.toFixed(4)}, ${origin.lon.toFixed(4)}` : "Home not set"}
          </StatusPill>
          {target && (
            <StatusPill tone="accent" mono>
              <Compass className="h-3 w-3" aria-hidden />
              {target.tower.label}
            </StatusPill>
          )}
          {target && (
            <StatusPill mono>
              Tilt {target.elevationTiltDeg != null ? `${fmtSigned(target.elevationTiltDeg, { decimals: 1, plus: true })}°` : NO_DATA}
            </StatusPill>
          )}
        </div>
        <button
          type="button"
          disabled={busyLookup}
          onClick={() => void onLookup()}
          className="og-btn og-btn-sm"
        >
          <Search className="h-3.5 w-3.5" aria-hidden />
          {busyLookup ? "Looking up…" : "Look up serving cell"}
        </button>
      </div>

      {!compact && (
        <TowerFinderControls
          home={home}
          origin={origin}
          hasOpencellidKey={Boolean(q.data?.hasOpencellidKey)}
          serving={serving}
          pinnedTowers={pinnedTowers}
          activeTowerId={target?.tower.id ?? null}
          onSelectTower={handleSelectTower}
          lastLookup={lastLookup}
          onClearLookup={() => setLastLookup(null)}
          busyLookup={busyLookup}
          onLookup={(req) => void onLookup(req)}
        />
      )}
    </div>
  );
}
