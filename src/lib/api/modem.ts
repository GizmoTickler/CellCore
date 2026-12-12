import type { AtCommandItem } from "@/types/cellcore";
import { apiDeleteJson, apiFetch, apiPostJson, apiPutJson } from "./client";

export type AtClass = "read" | "caution" | "dangerous";

export interface AtClassification {
  class: AtClass;
  reason: string;
  parts: Array<{ text: string; name: string; class: AtClass; reason: string }>;
}

export const getBootstrap = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/bootstrap");
export const getOverviewPulse = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/overview/pulse");
export const getPublicPreview = <T = Record<string, unknown>>() =>
  apiFetch<T>("/api/v1/public/preview", { skipAuthRedirect: true });

export const refreshModem = () => apiPostJson<{ ok?: boolean }>("/api/v1/modem/refresh", {});
export const getModemSecrets = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/modem/secrets");
export const setModemImei = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/modem/imei", body);

export async function sendAtCommand(command: string, timeoutSecs = 12, confirm = false): Promise<AtCommandItem> {
  return apiPostJson<AtCommandItem>(
    "/api/v1/modem/at",
    confirm ? { command, timeoutSecs, confirm: true } : { command, timeoutSecs }
  );
}

export async function classifyAtCommand(command: string): Promise<AtClassification> {
  return apiFetch<AtClassification>(`/api/v1/modem/at/classify?command=${encodeURIComponent(command)}`);
}

export interface CellularCapabilities {
  vendor: string;
  manufacturer: string;
  model: string;
  firmwareRev: string;
  imei: string;
  supportedLteBands: number[];
  supportedNr5gBands: number[];
  supportsCellLock: boolean;
  supportsQnwcfg: boolean;
  supportsPdcMbn: boolean;
  supportsAbSlots: boolean;
  atPort: string | null;
  version: string;
}

export const getCellularCapabilities = () => apiFetch<CellularCapabilities>("/api/v1/cellular/capabilities");

export const getCellularProfiles = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/profiles");
export const saveCellularProfile = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/profiles", body);
export const deleteCellularProfile = (index: number) =>
  apiDeleteJson<Record<string, unknown>>(`/api/v1/cellular/profiles?index=${encodeURIComponent(String(index))}`);
export const setProfilePause = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/profiles/pause", body);
export const applyCellularMbn = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/mbn", body);

export const getCellularBands = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/bands");
export const applyCellularBands = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/bands", body);
export const getCellularMode = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/mode");
export const applyCellularMode = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/mode", body);

export const getCellLock = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/cell-lock");
export const applyCellLock = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/cell-lock", body);
export const clearCellLock = (params: { rat?: string; confirmSeconds?: number; commitConfirm?: boolean } = {}) => {
  const qs = new URLSearchParams();
  if (params.rat) qs.set("rat", params.rat);
  if (params.confirmSeconds != null) qs.set("confirmSeconds", String(params.confirmSeconds));
  if (params.commitConfirm != null) qs.set("commitConfirm", String(params.commitConfirm));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiDeleteJson<Record<string, unknown>>(`/api/v1/cellular/cell-lock${suffix}`);
};

export const getRadioRevert = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/revert");
export const confirmRadioRevert = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/revert/confirm", body);
export const cancelRadioRevert = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/revert/cancel", body);

export const getCellScan = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/scan");
export const startCellScan = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/scan", body);
export const clearCellScan = () => apiDeleteJson<Record<string, unknown>>("/api/v1/cellular/scan");

export const getAntennaAlign = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/align");
export const controlAntennaAlign = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/align", body);

export const getTowerFinder = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/tower-finder");
export const saveTowerFinder = (body: Record<string, unknown>) => apiPutJson<Record<string, unknown>>("/api/v1/cellular/tower-finder", body);
export const lookupTowerFinder = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/tower-finder/lookup", body);

export const getRadioTuning = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/tuning");
export const applyRadioTuning = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/cellular/tuning", body);
export const getCellularDsp = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/cellular/dsp");

export interface GnssDop {
  pdop: number;
  hdop: number;
  vdop: number;
}

export interface GnssConstellationCount {
  visible: number;
  used: number;
}

export interface GnssStatusResponse {
  status: string;
  supported: boolean;
  serviceAvailable: boolean;
  enabled: boolean;
  autoSyncOrigin: boolean;
  fixStatus: "no_fix" | "2d" | "3d" | string;
  sessionStatus?: string;
  latitude?: number;
  longitude?: number;
  horUncCircularM?: number;
  altitudeWrtEllipsoidM?: number;
  speedHorizontalMps?: number;
  headingDeg?: number;
  timestampUtcMs?: number;
  dop?: GnssDop;
  constellations: {
    gps: GnssConstellationCount;
    glonass: GnssConstellationCount;
    galileo: GnssConstellationCount;
    beidou: GnssConstellationCount;
  };
  satellitesVisible: number;
  satellitesUsed: number;
  peakCn0DbHz?: number;
  updatedAt: number;
  redacted?: boolean;
}

export interface UssdHistoryEntry {
  direction: "outbound" | "inbound" | "system" | string;
  text: string;
  notificationType?: string;
  timestamp: number;
}

export interface UssdStatusResponse {
  status: string;
  supported: boolean;
  serviceAvailable: boolean;
  state: "idle" | "awaiting_reply" | "completed" | "timed_out" | "cancelled" | string;
  awaitingReply: boolean;
  lastResponse?: string;
  notificationType?: string;
  expiresInSecs?: number;
  updatedAt: number;
  history: UssdHistoryEntry[];
}

export const getGnssStatus = () => apiFetch<GnssStatusResponse>("/api/v1/cellular/gnss");
export const setGnssConfig = (body: { enabled: boolean; autoSyncOrigin?: boolean }) =>
  apiPutJson<GnssStatusResponse>("/api/v1/cellular/gnss", body);

export const getUssdStatus = () => apiFetch<UssdStatusResponse>("/api/v1/cellular/ussd");
export const sendUssd = (body: { action?: "send" | "reply"; code: string }) =>
  apiPostJson<UssdStatusResponse>("/api/v1/cellular/ussd", body);
export const cancelUssd = () => apiDeleteJson<UssdStatusResponse>("/api/v1/cellular/ussd");
