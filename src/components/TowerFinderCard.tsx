import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { ExternalLink, LocateFixed, Trash2 } from "lucide-react";
import { ChartFrame } from "./Charts";
import { Button, Callout, Cols, CopyButton, Fact, Facts, Input, SegmentedTabs, Tag } from "./ui";
import { apiFetch } from "@/lib/api";
import { fmtSigned } from "@/lib/format.ts";
import { angularDiffDeg, cardinalFromDeg, parseLatLonInput } from "@/lib/rf";
import { signalPercent } from "@/lib/signal.ts";
import { FormField } from "@/pages/cellular/shared";
import { useWsStore } from "@/stores/ws-store";

interface HomeLocation {
  lat: number;
  lon: number;
  label: string;
}

interface PinnedTower {
  id: string;
  label: string;
  mcc: string;
  mnc: string;
  rat: string;
  pci: number | null;
  gnbId: number | null;
  cellId: string;
  band: string;
  arfcn: number | null;
  lat: number;
  lon: number;
  source: string;
  savedAt: number;
}

interface DecodedServingCell {
  rat: string;
  mcc: string;
  mnc: string;
  band: string;
  pci: number | null;
  arfcn: number | null;
  tacHex: string;
  tacDec: number | null;
  cellIdHex: string;
  nciDec: number | null;
  gnbId: number | null;
  gnbId22: number | null;
  sectorId: number | null;
  enbId: number | null;
  taMeters: number | null;
  cellmapperUrl: string;
}

interface ActiveTowerTarget {
  tower: PinnedTower;
  bearingDeg: number;
  cardinal: string;
  distanceMeters: number;
  taMeters: number | null;
  taDeltaMeters: number | null;
}

interface TowerFinderResponse {
  status: string;
  home: HomeLocation | null;
  hasOpencellidKey: boolean;
  pinnedTowers: PinnedTower[];
  serving: DecodedServingCell | null;
  activeTarget: ActiveTowerTarget | null;
}

interface SweepBin {
  bestRsrp: number;
  bestSinr: number | null;
  count: number;
}

const SWEEP_BINS = 36; // 10-degree sectors around 360°

function latLonToTileFloat(lat: number, lon: number, zoom: number): { x: number; y: number } {
  const n = 2 ** zoom;
  const latRad = (lat * Math.PI) / 180;
  const x = ((lon + 180) / 360) * n;
  const y = ((1 - Math.log(Math.tan(latRad) + 1 / Math.cos(latRad)) / Math.PI) / 2) * n;
  return { x, y };
}

function chooseZoom(radiusMeters: number, lat: number, fitRadiusPx: number): number {
  const cosLat = Math.max(0.2, Math.cos((lat * Math.PI) / 180));
  const targetMpp = Math.max(1.5, radiusMeters / Math.max(40, fitRadiusPx));
  const z = Math.floor(Math.log2((156543.03392 * cosLat) / targetMpp));
  return Math.max(9, Math.min(16, z));
}


function fmtDist(meters: number, unit: "mi" | "km"): string {
  if (unit === "mi") {
    const miles = meters / 1609.344;
    if (miles >= 0.25) return `${miles.toFixed(2)} mi`;
    return `${Math.round(meters * 3.28084)} ft`;
  }
  if (meters >= 1000) return `${(meters / 1000).toFixed(2)} km`;
  return `${Math.round(meters)} m`;
}


/**
 * The compass: north up, the bearing to the pinned tower in the accent, the way the phone (or the
 * slider) points in ink, and one spoke per 10° sector that has been swept, as long as the best
 * reading taken in that direction. The longest spoke is drawn solid.
 */
function PolarCompassSvg({
  heading,
  targetBearing,
  targetLabel,
  sweep,
  liveRsrp,
}: {
  heading: number | null;
  targetBearing: number | null;
  targetLabel: string | null;
  sweep: Record<number, SweepBin>;
  liveRsrp: number | null;
}) {
  const titleId = useId();
  const cx = 140;
  const cy = 140;
  const maxR = 104;

  const toXY = (deg: number, r: number) => {
    const rad = ((deg - 90) * Math.PI) / 180;
    return [cx + r * Math.cos(rad), cy + r * Math.sin(rad)] as const;
  };

  const wedgePath = (degStart: number, degEnd: number, r: number) => {
    const [x1, y1] = toXY(degStart, r);
    const [x2, y2] = toXY(degEnd, r);
    return `M ${cx} ${cy} L ${x1.toFixed(1)} ${y1.toFixed(1)} A ${r.toFixed(1)} ${r.toFixed(1)} 0 0 1 ${x2.toFixed(1)} ${y2.toFixed(1)} Z`;
  };

  const bestBin = useMemo(() => {
    let best: { idx: number; rsrp: number } | null = null;
    for (const [k, b] of Object.entries(sweep)) {
      const idx = Number(k);
      if (!best || b.bestRsrp > best.rsrp) best = { idx, rsrp: b.bestRsrp };
    }
    return best;
  }, [sweep]);

  const summary = [
    heading != null ? `pointing ${heading}° ${cardinalFromDeg(heading)}` : null,
    targetBearing != null ? `tower at ${targetBearing}° ${cardinalFromDeg(targetBearing)}` : "no tower pinned",
    bestBin ? `strongest swept direction ${bestBin.idx * 10}° at ${bestBin.rsrp} dBm` : null,
  ]
    .filter(Boolean)
    .join(", ");

  return (
    <svg viewBox="0 0 280 280" className="qm-chart mx-auto block w-full max-w-[280px] select-none" role="img" aria-labelledby={titleId}>
      <title id={titleId}>Compass: {summary}</title>

      <circle cx={cx} cy={cy} r={maxR} fill="none" style={{ stroke: "var(--qm-rule-strong)" }} strokeWidth="1" />
      {[0.75, 0.5, 0.25].map((f) => (
        <circle key={f} className="grid" cx={cx} cy={cy} r={maxR * f} fill="none" />
      ))}

      {Array.from({ length: 36 }, (_, i) => {
        const deg = i * 10;
        const major = deg % 90 === 0;
        const med = deg % 30 === 0;
        const [x1, y1] = toXY(deg, maxR);
        const [x2, y2] = toXY(deg, maxR - (major ? 9 : med ? 6 : 3));
        return <line key={deg} x1={x1} y1={y1} x2={x2} y2={y2} style={{ stroke: major ? "var(--qm-ink)" : "var(--qm-rule-strong)" }} strokeWidth={major ? 1.5 : 1} />;
      })}

      {Object.entries(sweep).map(([k, bin]) => {
        const idx = Number(k);
        const r = maxR * Math.max(0.18, signalPercent("rsrp", bin.bestRsrp) / 100);
        const isBest = bestBin?.idx === idx;
        return (
          <path key={idx} d={wedgePath(idx * 10 - 4, idx * 10 + 4, r)} style={{ fill: "var(--qm-ink)" }} fillOpacity={isBest ? 0.85 : 0.22}>
            <title>
              {idx * 10}° {cardinalFromDeg(idx * 10)}: {bin.bestRsrp} dBm
              {bin.bestSinr != null ? `, SINR ${bin.bestSinr} dB` : ""} ({bin.count} {bin.count === 1 ? "reading" : "readings"})
            </title>
          </path>
        );
      })}

      {targetBearing != null &&
        (() => {
          const [tx, ty] = toXY(targetBearing, maxR);
          return (
            <g>
              <path d={wedgePath(targetBearing - 10, targetBearing + 10, maxR)} style={{ fill: "var(--qm-accent-soft)" }} />
              <line x1={cx} y1={cy} x2={tx} y2={ty} style={{ stroke: "var(--qm-accent)" }} strokeWidth="2" />
              <circle cx={tx} cy={ty} r="5" style={{ fill: "var(--qm-accent)", stroke: "var(--qm-paper)" }} strokeWidth="2">
                <title>{targetLabel ?? `Tower at ${targetBearing}°`}</title>
              </circle>
            </g>
          );
        })()}

      {heading != null &&
        (() => {
          const [hx, hy] = toXY(heading, maxR - 6);
          const [bx, by] = toXY(heading + 180, 20);
          const [lx, ly] = toXY(heading - 8, maxR - 20);
          const [rx, ry] = toXY(heading + 8, maxR - 20);
          return (
            <g>
              <line x1={bx} y1={by} x2={hx} y2={hy} style={{ stroke: "var(--qm-ink)" }} strokeWidth="2.5" />
              <path d={`M ${hx} ${hy} L ${lx} ${ly} L ${rx} ${ry} Z`} style={{ fill: "var(--qm-ink)" }} />
            </g>
          );
        })()}

      {(
        [
          ["N", 0],
          ["E", 90],
          ["S", 180],
          ["W", 270],
        ] as const
      ).map(([lbl, deg]) => {
        const [lx, ly] = toXY(deg, maxR + 18);
        return (
          <text key={lbl} x={lx} y={ly + 4} textAnchor="middle" className={lbl === "N" ? "val" : undefined}>
            {lbl}
          </text>
        );
      })}

      <circle cx={cx} cy={cy} r="20" style={{ fill: "var(--qm-paper)", stroke: "var(--qm-rule-strong)" }} strokeWidth="1" />
      <text x={cx} y={cy + 4} textAnchor="middle" className="val">
        {liveRsrp != null ? fmtSigned(Math.round(liveRsrp)) : "—"}
      </text>
    </svg>
  );
}

/** Interactive Sightline Map using keyless Esri Street / Satellite tiles + 1:1 pixel SVG overlay. */
function SightlineMap({
  home,
  target,
  taMeters,
  unit,
}: {
  home: HomeLocation | null;
  target: ActiveTowerTarget | null;
  taMeters: number | null;
  unit: "mi" | "km";
}) {
  const [failedTileKeys, setFailedTileKeys] = useState<Set<string>>(() => new Set());
  const [mapStyle, setMapStyle] = useState<"street" | "satellite">("street");
  const boxRef = useRef<HTMLDivElement | null>(null);
  const [boxSize, setBoxSize] = useState<{ w: number; h: number }>({ w: 520, h: 240 });

  useEffect(() => {
    setFailedTileKeys(new Set());
  }, [mapStyle, home?.lat, home?.lon, target?.tower.lat, target?.tower.lon]);

  useEffect(() => {
    const el = boxRef.current;
    if (!el) return;
    const measure = () => {
      const r = el.getBoundingClientRect();
      if (r.width > 40 && r.height > 40) {
        setBoxSize({ w: Math.round(r.width), h: Math.round(r.height) });
      }
    };
    measure();
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(measure) : null;
    ro?.observe(el);
    return () => ro?.disconnect();
  }, []);

  const geom = useMemo(() => {
    if (!home) return null;
    const W = boxSize.w;
    const H = boxSize.h;
    const centerLat = target ? (home.lat + target.tower.lat) / 2 : home.lat;
    const centerLon = target ? (home.lon + target.tower.lon) / 2 : home.lon;
    const fitRadiusPx = Math.min(W, H) * 0.42;
    const reqRadiusMeters = Math.max(
      target ? target.distanceMeters * 0.72 : 0,
      taMeters && taMeters > 0 ? taMeters : 0,
      1500
    );
    const zoom = chooseZoom(reqRadiusMeters, centerLat, fitRadiusPx);
    const c = latLonToTileFloat(centerLat, centerLon, zoom);
    const baseTx = Math.floor(c.x);
    const baseTy = Math.floor(c.y);
    const tileSize = 256;
    const toPx = (lat: number, lon: number) => {
      const f = latLonToTileFloat(lat, lon, zoom);
      return {
        x: W / 2 + (f.x - c.x) * tileSize,
        y: H / 2 + (f.y - c.y) * tileSize,
      };
    };
    const mpp = (156543.03392 * Math.cos((centerLat * Math.PI) / 180)) / 2 ** zoom;
    const halfCols = Math.ceil(W / 2 / tileSize) + 1;
    const halfRows = Math.ceil(H / 2 / tileSize) + 1;
    const service = mapStyle === "satellite" ? "World_Imagery" : "World_Street_Map";
    const tiles: { x: number; y: number; left: number; top: number; url: string }[] = [];
    for (let dx = -halfCols; dx <= halfCols; dx++) {
      for (let dy = -halfRows; dy <= halfRows; dy++) {
        const tx = baseTx + dx;
        const ty = baseTy + dy;
        tiles.push({
          x: tx,
          y: ty,
          left: W / 2 + (tx - c.x) * tileSize,
          top: H / 2 + (ty - c.y) * tileSize,
          url: `https://server.arcgisonline.com/ArcGIS/rest/services/${service}/MapServer/tile/${zoom}/${ty}/${tx}`,
        });
      }
    }
    const homePx = toPx(home.lat, home.lon);
    const towerPx = target ? toPx(target.tower.lat, target.tower.lon) : null;
    const taRadiusPx = taMeters && taMeters > 0 ? Math.min(Math.max(W, H), taMeters / mpp) : null;
    return { W, H, zoom, tiles, homePx, towerPx, taRadiusPx };
  }, [home, target, taMeters, boxSize, mapStyle]);


  const mapMeta = target ? (
    <span className="qm-fig">
      {target.bearingDeg}° {target.cardinal} · {fmtDist(target.distanceMeters, unit)}
    </span>
  ) : undefined;

  if (!geom || !home) {
    return (
      <ChartFrame title="Sightline">
        <div ref={boxRef} className="flex h-[240px] flex-col justify-center border border-rule px-4">
          <p className="text-sm font-semibold text-ink">No gateway location yet</p>
          <p className="mt-1 max-w-[46ch] text-xs text-muted">Save where the gateway is, below, to draw the line from it to the tower and the distance the network reports.</p>
        </div>
      </ChartFrame>
    );
  }

  const isSat = mapStyle === "satellite";
  const allTilesFailed = geom.tiles.length > 0 && failedTileKeys.size >= geom.tiles.length;
  // The overlay sits on map imagery, not on the page ground, so it carries its own halo.
  const onDark = isSat && !allTilesFailed;
  const mark = allTilesFailed ? "var(--qm-ink)" : onDark ? "#ffffff" : "#14171a";
  const halo = allTilesFailed ? "var(--qm-paper)" : onDark ? "#14171a" : "#ffffff";

  return (
    <ChartFrame title="Sightline" meta={mapMeta}>
      <div ref={boxRef} className="relative h-[240px] w-full overflow-hidden border border-rule bg-fill">
        {!allTilesFailed && (
          <div className="pointer-events-none absolute inset-0">
            {geom.tiles.map((t) => {
              const tileKey = `${mapStyle}-${geom.zoom}-${t.x}-${t.y}`;
              if (failedTileKeys.has(tileKey)) return null;
              return (
                <img
                  key={tileKey}
                  src={t.url}
                  alt=""
                  width={256}
                  height={256}
                  onError={() =>
                    setFailedTileKeys((prev) => {
                      if (prev.has(tileKey)) return prev;
                      const next = new Set(prev);
                      next.add(tileKey);
                      return next;
                    })
                  }
                  style={{ position: "absolute", left: `${t.left}px`, top: `${t.top}px`, width: "256px", height: "256px", maxWidth: "none" }}
                />
              );
            })}
          </div>
        )}
        <svg
          viewBox={`0 0 ${geom.W} ${geom.H}`}
          width={geom.W}
          height={geom.H}
          className="qm-chart relative z-[1] h-full w-full"
          role="img"
          aria-label={
            target
              ? `Map: the tower ${target.tower.label} is ${fmtDist(target.distanceMeters, unit)} away at ${target.bearingDeg}° ${target.cardinal} from ${home.label || "the gateway"}`
              : `Map centred on ${home.label || "the gateway"}; no tower pinned`
          }
        >
          {geom.taRadiusPx != null && (
            <>
              <circle cx={geom.homePx.x} cy={geom.homePx.y} r={geom.taRadiusPx} fill="none" stroke={halo} strokeWidth="3.5" strokeOpacity="0.7" />
              <circle cx={geom.homePx.x} cy={geom.homePx.y} r={geom.taRadiusPx} fill="none" stroke={mark} strokeWidth="1.5" strokeDasharray="5 4" />
            </>
          )}

          {geom.towerPx && (
            <>
              <line x1={geom.homePx.x} y1={geom.homePx.y} x2={geom.towerPx.x} y2={geom.towerPx.y} stroke={halo} strokeWidth="5" strokeOpacity="0.8" />
              <line x1={geom.homePx.x} y1={geom.homePx.y} x2={geom.towerPx.x} y2={geom.towerPx.y} style={{ stroke: "var(--qm-accent)" }} strokeWidth="2.5" />
              <circle cx={geom.towerPx.x} cy={geom.towerPx.y} r="6" style={{ fill: "var(--qm-accent)" }} stroke={halo} strokeWidth="2" />
              <text x={geom.towerPx.x + 11} y={geom.towerPx.y + 4} style={{ fill: mark, stroke: halo, fontWeight: 600 }} strokeWidth="3" paintOrder="stroke">
                {target?.tower.label}
              </text>
            </>
          )}

          <rect x={geom.homePx.x - 5} y={geom.homePx.y - 5} width="10" height="10" fill={mark} stroke={halo} strokeWidth="2" />
          <text x={geom.homePx.x + 10} y={geom.homePx.y - 8} style={{ fill: mark, stroke: halo, fontWeight: 600 }} strokeWidth="3" paintOrder="stroke">
            {home.label || "Gateway"}
          </text>
        </svg>

        {!allTilesFailed && <span className="pointer-events-none absolute bottom-1 right-1.5 z-[2] bg-paper px-1 text-2xs text-muted">© Esri</span>}
      </div>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <p className="text-xs text-muted">
          {allTilesFailed
            ? "Map imagery could not be loaded; the line and distances are still correct."
            : taMeters != null && taMeters > 0
              ? `Dashed ring: about ${fmtDist(taMeters, unit)}, the distance the network's timing reports.`
              : "Square: the gateway. Dot: the tower."}
        </p>
        <SegmentedTabs
          ariaLabel="Map imagery"
          value={mapStyle}
          onChange={setMapStyle}
          options={[
            { id: "street", label: "Street" },
            { id: "satellite", label: "Satellite" },
          ]}
        />
      </div>
    </ChartFrame>
  );
}

export function TowerFinderCard({
  meanRsrp,
  meanSinr,
  haptics,
}: {
  meanRsrp: number | null;
  meanSinr: number | null;
  haptics: boolean;
}) {
  const distUnit: "mi" | "km" = useWsStore((s) => (s.settings?.measurementUnit === "km" ? "km" : "mi"));
  const [data, setData] = useState<TowerFinderResponse | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ tone: "ok" | "warn" | "err"; text: string } | null>(null);

  // Inputs
  const [homeInput, setHomeInput] = useState("");
  const [towerInput, setTowerInput] = useState("");
  const [towerLabel, setTowerLabel] = useState("");
  const [showApiKey, setShowApiKey] = useState(false);
  const [apiKeyInput, setApiKeyInput] = useState("");

  // Compass & 360° Polar Sweep
  const [compassActive, setCompassActive] = useState(false);
  const [heading, setHeading] = useState<number | null>(null);
  const [manualHeading, setManualHeading] = useState<number>(0);
  const [sweep, setSweep] = useState<Record<number, SweepBin>>({});
  const lastLockBuzzRef = useRef<number>(0);

  const load = useCallback(async () => {
    try {
      const res = await apiFetch<TowerFinderResponse>("/api/v1/cellular/tower-finder");
      setData(res);
      if (res.home) {
        setHomeInput(`${res.home.lat.toFixed(5)}, ${res.home.lon.toFixed(5)}`);
      }
    } catch {
      // ignore initial load error
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Phone Magnetometer listener: prefer deviceorientationabsolute over simultaneous deviceorientation to prevent Android jitter
  useEffect(() => {
    if (!compassActive) return;
    let sawAbsolute = false;
    const applyEvent = (ev: DeviceOrientationEvent, isAbsoluteEvent: boolean) => {
      if (isAbsoluteEvent) sawAbsolute = true;
      else if (sawAbsolute) return;
      const iosHeading = (ev as DeviceOrientationEvent & { webkitCompassHeading?: number }).webkitCompassHeading;
      let deg: number | null = null;
      if (typeof iosHeading === "number" && Number.isFinite(iosHeading)) {
        deg = iosHeading;
      } else if (typeof ev.alpha === "number" && Number.isFinite(ev.alpha)) {
        deg = (360 - ev.alpha) % 360;
      }
      if (deg != null) {
        const rounded = Math.round(((deg % 360) + 360) % 360);
        setHeading(rounded);
      }
    };
    const onAbs = (ev: Event) => applyEvent(ev as DeviceOrientationEvent, true);
    const onRel = (ev: Event) => applyEvent(ev as DeviceOrientationEvent, false);
    window.addEventListener("deviceorientationabsolute", onAbs, true);
    window.addEventListener("deviceorientation", onRel, true);
    return () => {
      window.removeEventListener("deviceorientationabsolute", onAbs, true);
      window.removeEventListener("deviceorientation", onRel, true);
    };
  }, [compassActive]);

  const activeHeading = compassActive ? heading : manualHeading;
  const targetBearing = data?.activeTarget?.bearingDeg ?? null;

  // Record 360° sweep petal automatically while compass is active
  useEffect(() => {
    if (!compassActive || heading == null || meanRsrp == null) return;
    const binIdx = Math.round(heading / 10) % SWEEP_BINS;
    setSweep((prev) => {
      const cur = prev[binIdx];
      const nextRsrp = cur ? Math.max(cur.bestRsrp, meanRsrp) : meanRsrp;
      const nextSinr =
        meanSinr == null ? (cur?.bestSinr ?? null) : cur?.bestSinr != null ? Math.max(cur.bestSinr, meanSinr) : meanSinr;
      return {
        ...prev,
        [binIdx]: { bestRsrp: nextRsrp, bestSinr: nextSinr, count: (cur?.count ?? 0) + 1 },
      };
    });
  }, [compassActive, heading, meanRsrp, meanSinr]);

  // Subtle haptic tick when live compass locks onto target bearing (±10°)
  useEffect(() => {
    if (!compassActive || !haptics || heading == null || targetBearing == null) return;
    if (Math.abs(angularDiffDeg(heading, targetBearing)) <= 10) {
      const now = Date.now();
      if (now - lastLockBuzzRef.current > 3500) {
        lastLockBuzzRef.current = now;
        try {
          navigator.vibrate?.(30);
        } catch {
          // ignore
        }
      }
    }
  }, [compassActive, haptics, heading, targetBearing]);

  const toggleCompass = async () => {
    if (compassActive) {
      setCompassActive(false);
      return;
    }
    try {
      const DOE = DeviceOrientationEvent as unknown as { requestPermission?: () => Promise<string> };
      if (typeof DOE?.requestPermission === "function") {
        const perm = await DOE.requestPermission();
        if (perm !== "granted") {
          setMsg({ tone: "warn", text: "The browser refused the compass. Set the bearing by hand instead." });
          return;
        }
      }
      setCompassActive(true);
      setMsg({ tone: "ok", text: "Compass on. Turn slowly through a full circle to record each direction." });
    } catch {
      setCompassActive(true);
    }
  };

  const logManualSweep = () => {
    if (meanRsrp == null) return;
    const binIdx = Math.round(manualHeading / 10) % SWEEP_BINS;
    setSweep((prev) => {
      const cur = prev[binIdx];
      return {
        ...prev,
        [binIdx]: {
          bestRsrp: cur ? Math.max(cur.bestRsrp, meanRsrp) : meanRsrp,
          bestSinr: meanSinr ?? cur?.bestSinr ?? null,
          count: (cur?.count ?? 0) + 1,
        },
      };
    });
  };

  const usePhoneGps = () => {
    if (!navigator.geolocation) {
      setMsg({ tone: "err", text: "This browser cannot give a location. Enter the latitude and longitude instead." });
      return;
    }
    setBusy("gps");
    navigator.geolocation.getCurrentPosition(
      async (pos) => {
        try {
          const res = await apiFetch<TowerFinderResponse>("/api/v1/cellular/tower-finder", {
            method: "PUT",
            body: JSON.stringify({
              home: { lat: pos.coords.latitude, lon: pos.coords.longitude, label: "Home" },
            }),
          });
          setData(res);
          setHomeInput(`${pos.coords.latitude.toFixed(5)}, ${pos.coords.longitude.toFixed(5)}`);
          setMsg({ tone: "ok", text: "Gateway location saved from this device." });
        } catch (e) {
          setMsg({ tone: "err", text: e instanceof Error ? e.message : "The location could not be saved." });
        } finally {
          setBusy(null);
        }
      },
      (err) => {
        setBusy(null);
        setMsg({ tone: "warn", text: `No location from this device (${err.message}). Enter the latitude and longitude instead.` });
      },
      { enableHighAccuracy: true, timeout: 10000 }
    );
  };

  const saveHomeManual = async () => {
    const parsed = parseLatLonInput(homeInput);
    if (!parsed) {
      setMsg({ tone: "warn", text: "Enter the gateway location as latitude, longitude, or paste a map link." });
      return;
    }
    setBusy("home");
    try {
      const res = await apiFetch<TowerFinderResponse>("/api/v1/cellular/tower-finder", {
        method: "PUT",
        body: JSON.stringify({ home: { lat: parsed.lat, lon: parsed.lon, label: "Home" } }),
      });
      setData(res);
      setMsg({ tone: "ok", text: "Gateway location saved." });
    } catch (e) {
      setMsg({ tone: "err", text: e instanceof Error ? e.message : "The location could not be saved." });
    } finally {
      setBusy(null);
    }
  };

  const pinTowerManual = async () => {
    const parsed = parseLatLonInput(towerInput);
    if (!parsed) {
      setMsg({ tone: "warn", text: "Enter the tower location as latitude, longitude, or paste a map link." });
      return;
    }
    setBusy("tower");
    try {
      const s = data?.serving;
      const res = await apiFetch<TowerFinderResponse>("/api/v1/cellular/tower-finder", {
        method: "PUT",
        body: JSON.stringify({
          upsertTower: {
            id: s?.gnbId ? `gnb-${s.gnbId}` : s?.pci != null ? `pci-${s.pci}` : "",
            label: towerLabel.trim() || (s ? `${s.band || s.rat} PCI ${s.pci ?? "?"}` : "Tower"),
            mcc: s?.mcc ?? "",
            mnc: s?.mnc ?? "",
            rat: s?.rat ?? "",
            pci: s?.pci ?? null,
            gnbId: s?.gnbId ?? null,
            cellId: s?.cellIdHex ?? "",
            band: s?.band ?? "",
            arfcn: s?.arfcn ?? null,
            lat: parsed.lat,
            lon: parsed.lon,
            source: "manual",
            savedAt: 0,
          },
        }),
      });
      setData(res);
      setTowerInput("");
      setTowerLabel("");
      setMsg({ tone: "ok", text: "Tower pinned. The bearing and the map are updated." });
    } catch (e) {
      setMsg({ tone: "err", text: e instanceof Error ? e.message : "The tower could not be pinned." });
    } finally {
      setBusy(null);
    }
  };

  const runAutoLookup = async () => {
    setBusy("lookup");
    setMsg(null);
    try {
      const res = await apiFetch<{
        found: boolean;
        lat?: number;
        lon?: number;
        accuracyMeters?: number;
        source?: string;
        message?: string;
      }>("/api/v1/cellular/tower-finder/lookup", { method: "POST", body: JSON.stringify({}) });
      if (res.found && res.lat != null && res.lon != null) {
        const s = data?.serving;
        const saved = await apiFetch<TowerFinderResponse>("/api/v1/cellular/tower-finder", {
          method: "PUT",
          body: JSON.stringify({
            upsertTower: {
              id: s?.gnbId ? `gnb-${s.gnbId}` : s?.pci != null ? `pci-${s.pci}` : "",
              label: s ? `${s.band || s.rat} PCI ${s.pci ?? "?"}` : "Tower",
              mcc: s?.mcc ?? "",
              mnc: s?.mnc ?? "",
              rat: s?.rat ?? "",
              pci: s?.pci ?? null,
              gnbId: s?.gnbId ?? null,
              cellId: s?.cellIdHex ?? "",
              band: s?.band ?? "",
              arfcn: s?.arfcn ?? null,
              lat: res.lat,
              lon: res.lon,
              source: res.source ?? "lookup",
              savedAt: 0,
            },
          }),
        });
        setData(saved);
        setMsg({
          tone: "ok",
          text: `Found in ${res.source} at ${res.lat.toFixed(5)}, ${res.lon.toFixed(5)}${res.accuracyMeters ? `, within ${Math.round(res.accuracyMeters)} m` : ""}, and pinned.`,
        });
      } else {
        setMsg({ tone: "warn", text: res.message || "This tower is not in the public database. Open CellMapper and copy its location from there." });
      }
    } catch (e) {
      setMsg({ tone: "err", text: e instanceof Error ? e.message : "The lookup failed." });
    } finally {
      setBusy(null);
    }
  };

  const deleteTower = async (id: string) => {
    setBusy(`del-${id}`);
    try {
      const res = await apiFetch<TowerFinderResponse>("/api/v1/cellular/tower-finder", {
        method: "PUT",
        body: JSON.stringify({ deleteTowerId: id }),
      });
      setData(res);
    } finally {
      setBusy(null);
    }
  };

  const saveApiKey = async (clear = false) => {
    setBusy("apikey");
    try {
      const res = await apiFetch<TowerFinderResponse>("/api/v1/cellular/tower-finder", {
        method: "PUT",
        body: JSON.stringify(clear ? { clearOpencellidKey: true } : { opencellidApiKey: apiKeyInput }),
      });
      setData(res);
      setApiKeyInput("");
      setMsg({ tone: "ok", text: clear ? "OpenCelliD key removed." : "OpenCelliD key saved on the gateway." });
    } catch (e) {
      setMsg({ tone: "err", text: e instanceof Error ? e.message : "The key could not be saved." });
    } finally {
      setBusy(null);
    }
  };

  const serving = data?.serving ?? null;
  const activeTarget = data?.activeTarget ?? null;
  const headingDelta =
    activeHeading != null && targetBearing != null ? angularDiffDeg(targetBearing, activeHeading) : null;

  const peakSweep = useMemo(() => {
    let best: { deg: number; rsrp: number } | null = null;
    for (const [k, b] of Object.entries(sweep)) {
      const deg = Number(k) * 10;
      if (!best || b.bestRsrp > best.rsrp) best = { deg, rsrp: b.bestRsrp };
    }
    return best;
  }, [sweep]);

  const aligned = headingDelta != null && Math.abs(headingDelta) <= 10;
  const guidance =
    targetBearing == null
      ? "Pin the tower to get a bearing to turn to."
      : headingDelta == null
        ? `The tower is at ${targetBearing}° ${cardinalFromDeg(targetBearing)}.`
        : aligned
          ? "Pointing at the tower."
          : headingDelta > 0
            ? `Turn ${Math.round(headingDelta)}° to the right.`
            : `Turn ${Math.round(Math.abs(headingDelta))}° to the left.`;
  const stationId = serving?.gnbId ?? serving?.enbId ?? null;
  const sweptCount = Object.keys(sweep).length;

  return (
    <div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
        {serving ? (
          <>
            <Tag>{serving.rat || "Cellular"}</Tag>
            <span className="qm-fig text-ink">
              {serving.band || "—"} · PCI {serving.pci ?? "—"}
            </span>
            {stationId != null && (
              <span className="inline-flex items-center gap-1 text-muted">
                {serving.gnbId != null ? "gNB" : "eNB"} <span className="qm-fig text-ink">{stationId}</span>
                <CopyButton value={String(stationId)} label="ID" />
              </span>
            )}
            {serving.sectorId != null && (
              <span className="text-muted">
                Sector <span className="qm-fig text-ink">{serving.sectorId}</span>
              </span>
            )}
            {serving.tacDec != null && (
              <span className="text-muted">
                TAC <span className="qm-fig text-ink">{serving.tacDec}</span>
              </span>
            )}
          </>
        ) : (
          <span className="text-muted">Waiting for the serving cell.</span>
        )}
        <span className="ml-auto flex flex-wrap items-center gap-2">
          {serving?.cellmapperUrl && (
            <a href={serving.cellmapperUrl} target="_blank" rel="noopener noreferrer" className="qm-link qm-touch inline-flex items-center gap-1 text-xs">
              CellMapper
              <ExternalLink className="h-3 w-3" aria-hidden />
            </a>
          )}
          <Button size="sm" onClick={runAutoLookup} loading={busy === "lookup"}>
            Look up this tower
          </Button>
        </span>
      </div>

      {msg && (
        <Callout tone={msg.tone === "ok" ? "good" : msg.tone === "warn" ? "warn" : "bad"} className="mt-3" role={msg.tone === "err" ? "alert" : "status"}>
          {msg.text}
        </Callout>
      )}

      <Cols ratio="even">
        <div className="min-w-0">
          <ChartFrame title="Compass" meta={activeHeading != null ? <span className="qm-fig">{activeHeading}° {cardinalFromDeg(activeHeading)}</span> : undefined}>
            <PolarCompassSvg
              heading={activeHeading}
              targetBearing={targetBearing}
              targetLabel={activeTarget ? `${activeTarget.tower.label} (${activeTarget.bearingDeg}°)` : null}
              sweep={sweep}
              liveRsrp={meanRsrp}
            />
          </ChartFrame>
          <p className="mt-3 text-md font-semibold text-ink" role="status">
            {guidance}
          </p>
          <p className="mt-1 text-xs text-muted">
            {peakSweep ? (
              <>
                Strongest direction swept so far:{" "}
                <span className="qm-fig text-ink">
                  {peakSweep.deg}° {cardinalFromDeg(peakSweep.deg)}
                </span>{" "}
                at <span className="qm-fig text-ink">{fmtSigned(peakSweep.rsrp)} dBm</span>.
              </>
            ) : (
              "Turn through a full circle to record the reading in each direction. The centre figure is RSRP in dBm."
            )}
          </p>

          <div className="mt-4 flex flex-wrap items-center gap-2">
            <Button variant={compassActive ? "primary" : "secondary"} aria-pressed={compassActive} onClick={toggleCompass}>
              {compassActive ? "Phone compass on" : "Use this phone's compass"}
            </Button>
            {sweptCount > 0 && (
              <Button variant="ghost" destructive onClick={() => setSweep({})}>
                Clear sweep
              </Button>
            )}
          </div>

          {!compassActive && (
            <FormField label="Bearing by hand" htmlFor="tf-bearing" hint="Without a phone compass: set the direction the antenna points, then record the reading there." className="mt-4">
              <div className="flex items-center gap-3">
                <input
                  id="tf-bearing"
                  type="range"
                  min={0}
                  max={359}
                  step={5}
                  value={manualHeading}
                  onChange={(e) => setManualHeading(Number(e.target.value))}
                  aria-valuetext={`${manualHeading}° ${cardinalFromDeg(manualHeading)}`}
                  className="h-11 min-w-0 flex-1"
                  style={{ accentColor: "var(--qm-accent)" }}
                />
                <span className="qm-fig w-[7ch] text-right text-sm text-ink">
                  {manualHeading}° {cardinalFromDeg(manualHeading)}
                </span>
                <Button onClick={logManualSweep} disabled={meanRsrp == null}>
                  Record
                </Button>
              </div>
            </FormField>
          )}
        </div>

        <div className="min-w-0">
          <SightlineMap home={data?.home ?? null} target={activeTarget} taMeters={serving?.taMeters ?? null} unit={distUnit} />

          {activeTarget && (
            <Facts cols={3} className="mt-4">
              <Fact label="Tower bearing">
                {activeTarget.bearingDeg}° {activeTarget.cardinal}
              </Fact>
              <Fact label="Distance" sub="straight line">
                {fmtDist(activeTarget.distanceMeters, distUnit)}
              </Fact>
              <Fact
                label="Against timing"
                sub={activeTarget.taDeltaMeters == null ? "no timing reading" : Math.abs(activeTarget.taDeltaMeters) <= 600 ? "agrees" : "does not agree; check the pin"}
                title="Pinned distance minus the distance the network's timing advance reports. Within about 600 m the two agree."
              >
                {activeTarget.taDeltaMeters == null ? "—" : `${activeTarget.taDeltaMeters >= 0 ? "+" : "−"}${fmtDist(Math.abs(activeTarget.taDeltaMeters), distUnit)}`}
              </Fact>
            </Facts>
          )}

          <div className="mt-5 grid gap-4 sm:grid-cols-2">
            <FormField label="Gateway location" htmlFor="tf-home" hint="Latitude, longitude, or a pasted map link.">
              <div className="flex gap-2">
                <Input id="tf-home" value={homeInput} onChange={(e) => setHomeInput(e.target.value)} placeholder="39.1234, -84.5678" className="min-w-0 flex-1" />
                <Button onClick={saveHomeManual} loading={busy === "home"}>
                  Save
                </Button>
              </div>
              <Button variant="link" className="qm-touch mt-1" onClick={usePhoneGps} disabled={busy === "gps"}>
                <LocateFixed className="h-3.5 w-3.5" aria-hidden />
                {busy === "gps" ? "Locating…" : "Use this device's location"}
              </Button>
            </FormField>

            <FormField label="Tower location" htmlFor="tf-tower" hint="Copy it from CellMapper or a map, then pin it to the serving cell.">
              <div className="flex gap-2">
                <Input id="tf-tower" value={towerInput} onChange={(e) => setTowerInput(e.target.value)} placeholder="Latitude, longitude or map link" className="min-w-0 flex-1" />
                <Button variant="primary" onClick={pinTowerManual} loading={busy === "tower"}>
                  Pin
                </Button>
              </div>
              <Button variant="link" className="qm-touch mt-1" aria-expanded={showApiKey} onClick={() => setShowApiKey((v) => !v)}>
                {data?.hasOpencellidKey ? "OpenCelliD key saved" : "Add an OpenCelliD key for lookups"}
              </Button>
            </FormField>
          </div>

          {showApiKey && (
            <FormField label="OpenCelliD key" htmlFor="tf-key" hint="Optional and free (1,000 lookups a day). Stored on the gateway, readable only by it." className="mt-4">
              <div className="flex flex-wrap gap-2">
                <Input id="tf-key" type="password" autoComplete="off" value={apiKeyInput} onChange={(e) => setApiKeyInput(e.target.value)} className="min-w-[12rem] flex-1" />
                <Button onClick={() => saveApiKey(false)} disabled={!apiKeyInput.trim()} loading={busy === "apikey"}>
                  Save key
                </Button>
                {data?.hasOpencellidKey && (
                  <Button variant="ghost" destructive onClick={() => saveApiKey(true)} disabled={busy === "apikey"}>
                    Remove
                  </Button>
                )}
              </div>
            </FormField>
          )}

          {data && data.pinnedTowers.length > 0 && (
            <div className="mt-5">
              <h3 className="qm-eyebrow">Pinned towers</h3>
              <ul className="mt-1 border-t border-rule">
                {data.pinnedTowers.map((t) => (
                  <li key={t.id} className="flex min-h-11 items-center gap-3 border-b border-rule text-sm">
                    <span className="min-w-0 truncate font-medium text-ink">{t.label}</span>
                    <span className="qm-fig ml-auto shrink-0 text-xs text-muted">
                      {t.lat.toFixed(4)}, {t.lon.toFixed(4)}
                    </span>
                    <Button variant="ghost" size="sm" iconOnly className="qm-touch" onClick={() => deleteTower(t.id)} loading={busy === `del-${t.id}`} aria-label={`Remove pinned tower ${t.label}`}>
                      <Trash2 className="h-3.5 w-3.5" aria-hidden />
                    </Button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </Cols>
    </div>
  );
}
