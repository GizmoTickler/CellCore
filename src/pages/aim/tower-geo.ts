import { NO_DATA } from "@/lib/format";
import { buildCellMapperUrl, cardinalFromDeg } from "@/lib/rf";
import type { ServingCellInfo } from "@/types/cellcore";

export interface HomeLocation {
  lat: number;
  lon: number;
  label?: string;
  altM?: number | null;
}

export interface PinnedTower {
  id: string;
  label: string;
  mcc?: string;
  mnc?: string;
  rat?: string;
  pci?: number | null;
  gnbId?: number | null;
  cellId?: string;
  band?: string;
  arfcn?: number | null;
  lat: number;
  lon: number;
  altM?: number | null;
  source?: string;
  savedAt?: number;
}

export interface DecodedServingCell {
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

export interface ActiveTowerTarget {
  tower: PinnedTower;
  bearingDeg: number;
  trueNorthBearingDeg?: number;
  cardinal: string;
  distanceMeters: number;
  elevationTiltDeg?: number | null;
  taMeters?: number | null;
  taDeltaMeters?: number | null;
}

export interface TowerFinderResp {
  home?: HomeLocation | null;
  gnssOrigin?: {
    lat: number;
    lon: number;
    altM?: number | null;
    horizUncM?: number | null;
    syncedAt?: number;
  } | null;
  hasOpencellidKey?: boolean;
  pinnedTowers?: PinnedTower[];
  serving?: DecodedServingCell | null;
  activeTarget?: ActiveTowerTarget | null;
}

export interface TowerLookupResp {
  found?: boolean;
  source?: string;
  lat?: number;
  lon?: number;
  accuracyMeters?: number | null;
  distanceMeters?: number | null;
  trueNorthBearingDeg?: number | null;
  cardinal?: string | null;
  elevationTiltDeg?: number | null;
  taDistanceDeltaM?: number | null;
  providersTried?: string[];
  /** Why each provider failed, when nothing was found. */
  errors?: string[];
  message?: string;
}

/** POST /cellular/tower-finder/lookup. A field left out is taken from the serving cell. */
export interface TowerLookupReq {
  mcc?: string;
  mnc?: string;
  tac?: number;
  cellId?: number;
  pci?: number;
  rat?: string;
  towerAltM?: number;
}

/** What identifies a pinned tower's cell. */
export type TowerCell = Pick<PinnedTower, "mcc" | "mnc" | "rat" | "pci" | "gnbId" | "cellId" | "band" | "arfcn">;

/** The cell a lookup asked about: its own fields over the serving cell's, as the daemon merges them. */
export function lookupCell(req: TowerLookupReq, s: DecodedServingCell | null): TowerCell {
  const rat = req.rat ?? s?.rat ?? "";
  const other = req.cellId != null && req.cellId !== s?.nciDec;
  const site = other ? Math.floor(req.cellId! / (rat.includes("NR") ? 4096 : 256)) : (s?.gnbId ?? s?.enbId ?? null);
  return {
    mcc: req.mcc ?? s?.mcc ?? "",
    mnc: req.mnc ?? s?.mnc ?? "",
    rat,
    pci: req.pci ?? (other ? null : (s?.pci ?? null)),
    gnbId: site,
    cellId: other ? req.cellId!.toString(16).toUpperCase() : (s?.cellIdHex ?? ""),
    band: other ? "" : (s?.band ?? ""),
    arfcn: other ? null : (s?.arfcn ?? null),
  };
}

/** Up (+) or down (-) from the antenna to the tower, as tower_finder.rs computes it. Null without both heights. */
export function elevationTiltDeg(distanceM: number, originAltM: number | null | undefined, towerAltM: number | null | undefined): number | null {
  if (originAltM == null || towerAltM == null) return null;
  return Math.round(((Math.atan2(towerAltM - originAltM, distanceM) * 180) / Math.PI) * 100) / 100;
}

/** A typed height in metres: null when empty, undefined when it is not a number. */
export function parseAlt(text: string): number | null | undefined {
  const t = text.trim();
  if (!t) return null;
  return /^-?\d+(\.\d+)?$/.test(t) ? Number(t) : undefined;
}

const WGS84_MEAN_RADIUS_M = 6_371_008.8;

export function haversineMeters(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const toRad = (d: number) => (d * Math.PI) / 180;
  const p1 = toRad(lat1);
  const p2 = toRad(lat2);
  const dp = toRad(lat2 - lat1);
  const dl = toRad(lon2 - lon1);
  const a = Math.sin(dp / 2) ** 2 + Math.cos(p1) * Math.cos(p2) * Math.sin(dl / 2) ** 2;
  const c = 2 * Math.atan2(Math.sqrt(Math.min(1, Math.max(0, a))), Math.sqrt(Math.max(0, 1 - a)));
  return Math.round(WGS84_MEAN_RADIUS_M * c);
}

export function forwardAzimuthDeg(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const toRad = (d: number) => (d * Math.PI) / 180;
  const p1 = toRad(lat1);
  const p2 = toRad(lat2);
  const dl = toRad(lon2 - lon1);
  const y = Math.sin(dl) * Math.cos(p2);
  const x = Math.cos(p1) * Math.sin(p2) - Math.sin(p1) * Math.cos(p2) * Math.cos(dl);
  const deg = (((Math.atan2(y, x) * 180) / Math.PI) + 360) % 360;
  return Math.round(deg * 10) / 10;
}

export function fmtDistance(m: number | null | undefined): string {
  if (m == null || !Number.isFinite(m) || m <= 0) return NO_DATA;
  return m >= 1000 ? `${(m / 1000).toFixed(2)} km` : `${Math.round(m)} m`;
}

export function buildTargetFromTower(
  origin: { lat: number; lon: number; altM?: number | null } | null | undefined,
  tower: PinnedTower | null | undefined,
  taMeters: number | null
): ActiveTowerTarget | null {
  if (!origin || !tower) return null;
  const distanceMeters = haversineMeters(origin.lat, origin.lon, tower.lat, tower.lon);
  const bearingDeg = forwardAzimuthDeg(origin.lat, origin.lon, tower.lat, tower.lon);
  const taDeltaMeters = taMeters != null && taMeters > 0 ? Math.round(distanceMeters - taMeters) : null;
  return {
    tower,
    bearingDeg,
    trueNorthBearingDeg: bearingDeg,
    cardinal: cardinalFromDeg(bearingDeg),
    distanceMeters,
    elevationTiltDeg: elevationTiltDeg(distanceMeters, origin.altM, tower.altM),
    taMeters,
    taDeltaMeters,
  };
}

/** Decode 36-bit NR gNB ID + Sector ID or 28-bit LTE eNB ID + Sector ID from hex cellId when backend serving is absent. */
export function decodeServingFallback(
  serving: ServingCellInfo | null | undefined,
  taMeters: number | null,
  home: HomeLocation | null | undefined
): DecodedServingCell | null {
  if (!serving) return null;
  const ratUpper = (serving.rat || "").toUpperCase();
  const isNr = ratUpper.includes("NR");
  const isLte = ratUpper.includes("LTE");
  const cleanHex = (s: string) => s.trim().replace(/^0x/i, "");
  const ciHex = cleanHex(serving.cellId || "");
  const tacHex = cleanHex(serving.tac || "");
  let nciDec: number | null = null;
  let gnbId: number | null = null;
  let gnbId22: number | null = null;
  let sectorId: number | null = null;
  let enbId: number | null = null;
  if (ciHex && /^[0-9a-fA-F]+$/.test(ciHex)) {
    const val = BigInt(`0x${ciHex}`);
    nciDec = Number(val);
    if (isNr) {
      gnbId = Number(val >> 12n);
      gnbId22 = Number(val >> 14n);
      sectorId = Number(val & 0xfffn);
    } else if (isLte) {
      enbId = Number(val >> 8n);
      sectorId = Number(val & 0xffn);
    }
  }
  const tacDec = tacHex && /^[0-9a-fA-F]+$/.test(tacHex) ? parseInt(tacHex, 16) : null;
  return {
    rat: serving.rat,
    mcc: serving.mcc,
    mnc: serving.mnc,
    band: serving.band,
    pci: serving.pci,
    arfcn: serving.arfcn,
    tacHex: serving.tac,
    tacDec,
    cellIdHex: serving.cellId,
    nciDec,
    gnbId,
    gnbId22,
    sectorId,
    enbId,
    taMeters,
    cellmapperUrl: buildCellMapperUrl(serving.mcc || "", serving.mnc || "", serving.rat || "NR", home),
  };
}
