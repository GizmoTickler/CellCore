import { useAuthStore } from "@/stores/auth-store";
import { useWsStore } from "@/stores/ws-store";
import type {
  FirmwareAbFlashRequest,
  FirmwareAbInspectReport,
  FirmwareAbScope,
  FirmwareAbStatus,
  FirmwareAbSwitchRequest,
  FirmwareUploadResponse,
  StagedFirmwareFile,
} from "@/types/cellcore";
import { ApiError, apiDeleteJson, apiFetch, apiFetchBlob, apiPostJson, apiPutJson, type ApiRequestOptions } from "./client";

export interface ConfigBackupDiffItem {
  id: string;
  label: string;
  /** Touches the live cellular link; never preselected. */
  radio: boolean;
  defaultSelected: boolean;
  /** False when the bundle does not contain this section. */
  applicable: boolean;
  changes: Array<{ field: string; from: unknown; to: unknown }>;
  note: string | null;
}

/** HTTP 200 `success`, or 207 `partial` when a section failed or was skipped. */
export interface ConfigBackupApplyResponse {
  status: "success" | "partial";
  results: Array<{ id: string; ok: boolean; message: string }>;
}

export interface ConfigBackupPreviewResponse {
  status: string;
  bundle: {
    createdAt: number;
    appVersion: string;
    includesIdentifiers: boolean;
    hasRadio: boolean;
    hasDataplane: boolean;
    profiles: number;
  };
  failoverActive: boolean;
  items: ConfigBackupDiffItem[];
}

export interface SystemOtaStatus {
  package: string;
  installedVersion: string | null;
  availableVersion: string | null;
  availableVersions: string[];
  updateAvailable: boolean;
  state: "upToDate" | "updateAvailable" | "feedOlder" | "unknown" | string;
  lastChecked: number | null;
  signatureVerified: boolean | null;
  signerKeyId: string;
  lastCheck: Record<string, unknown> | null;
  daemonVersion: string;
  errors: string[];
  upgrade: Record<string, unknown> | null;
  upgradeLog: string[];
}

export interface SystemOtaActionReq {
  action: "check" | "upgrade" | "upgradeBundle";
  version?: string;
  confirm?: string;
  allowDowngrade?: boolean;
}

export interface AdminSystemResponse {
  hostname: string;
  zonename: string;
  timezone: string;
  ntp: {
    present: boolean;
    enabled: boolean;
    server: boolean;
    servers: string[];
  };
  time: {
    epoch: number;
    local: string;
    uptime: number;
    ntpdRunning: boolean;
    ntpdPid?: number | null;
    stratumSeen: boolean;
  };
  sync: {
    /** "cellcore", the name of another time service, or null when time sync is off. */
    keeper: string | null;
    synced: boolean;
    lastSync: number | null;
    /** How far the clock was off at the last check. */
    offsetMs: number | null;
    source: string | null;
    stratum: number | null;
    lastError: string | null;
    /** The local network gets answers. */
    serving: boolean;
  };
}

export interface AdminSystemSaveReq {
  hostname: string;
  zonename: string;
  ntpEnabled: boolean;
  ntpServer: boolean;
  ntpServers: string[];
}

export interface AdminTimezonesResponse {
  zones: string[];
}

export interface AdminAccessInstance {
  id: string;
  enabled: boolean;
  port: number;
  passwordAuth: boolean;
  rootPasswordAuth: boolean;
  interface: string;
  maxAuthTries?: string | null;
  useDropbear?: boolean;
}

export interface AdminAccessKey {
  line: number;
  keyType: string;
  bits: number;
  fingerprint: string;
  comment: string;
  options: string | null;
  forcedCommand: string | null;
}

export interface AdminAccessResponse {
  instances: AdminAccessInstance[];
  service: { running: boolean; pid: number | null };
  listening: number[];
  interfaces: string[];
  keys: AdminAccessKey[];
  keyErrors: Array<{ line: number; error: string }>;
  /** The SSH server built into cellcored; when it is not serving, dropbear is. */
  server: { serving: boolean; connections: number; programs: number; logins: number; refused: number; dropbearKeptBecause: string[] };
  shellKeys: number;
}

export interface AdminDropbearSaveReq {
  id?: string;
  port: string | number;
  passwordAuth: boolean;
  rootPasswordAuth: boolean;
  interface?: string;
  useDropbear?: boolean;
  confirm?: string;
}

export const getSystemInternals = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/system/internals");
export const setUsbGadget = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/system/usb-gadget", body);
export const runReconcile = () => apiPostJson<Record<string, unknown>>("/api/v1/system/reconcile", {});
export const getSystemLogs = <T = Record<string, unknown>>(params = "") => apiFetch<T>(`/api/v1/system/logs${params}`);
export const getMaintenance = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/system/maintenance");
export const saveMaintenance = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/system/maintenance", body);
export const rebootSystem = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/system/reboot", body);
export const getSafeMode = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/system/safe-mode");
export const exitSafeMode = () => apiPostJson<Record<string, unknown>>("/api/v1/system/safe-mode/exit", {});
export const completeSetup = () => apiPostJson<Record<string, unknown>>("/api/v1/system/setup/complete", {});
export const resetSetup = () => apiDeleteJson<Record<string, unknown>>("/api/v1/system/setup/complete");
export const getSystemOta = <T = SystemOtaStatus>() => apiFetch<T>("/api/v1/system/ota");
export const runSystemOta = (body: SystemOtaActionReq, options?: ApiRequestOptions) => apiPostJson<Record<string, unknown>>("/api/v1/system/ota", body, options);
/** A release's signed `.tar.gz`, for a gateway without internet. The gateway checks and keeps it; `upgradeBundle` installs it. */
export const uploadOtaBundle = (file: File) =>
  apiFetch<{ bundle: { package: string; version: string; signerKeyId: string; installedVersion: string } }>("/api/v1/system/ota/bundle", {
    method: "POST",
    body: file,
    headers: { "Content-Type": "application/octet-stream" },
  });
export const getSystemSettings = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/system/settings");
export const saveSystemSettings = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/system/settings", body);

// Declarative pure-Rust JSON config backup & diff-restore (appbackup.rs)
export const exportConfigBackup = (includeIdentifiers = false, includeSecrets = false) => {
  const flags = [includeIdentifiers && "identifiers=1", includeSecrets && "secrets=1"].filter(Boolean).join("&");
  const query = flags && `?${flags}`;
  return apiFetchBlob(`/api/v1/system/config-backup/export${query}`);
};
export const previewConfigBackup = (bundleJson: string) =>
  apiFetch<ConfigBackupPreviewResponse>("/api/v1/system/config-backup/preview", {
    method: "POST",
    body: bundleJson,
    headers: { "Content-Type": "application/json" },
  });
export const applyConfigBackup = (body: { bundle: unknown; items: string[]; confirm?: string }, options?: ApiRequestOptions) =>
  apiPostJson<ConfigBackupApplyResponse>("/api/v1/system/config-backup/apply", body, options);

export const getFirmwareAbStatus = () => apiFetch<FirmwareAbStatus>("/api/v1/system/firmware-ab");
export const getFirmwareAbStaged = () => apiFetch<{ files: StagedFirmwareFile[] }>("/api/v1/system/firmware-ab/staged");
export const deleteFirmwareAbStaged = (name: string) =>
  apiDeleteJson<{ ok: boolean }>(`/api/v1/system/firmware-ab/staged?name=${encodeURIComponent(name)}`);
export const inspectFirmwareAb = (params: {
  path: string;
  scope?: FirmwareAbScope;
  allowProjectMismatch?: boolean;
  allowNoManifest?: boolean;
}) => apiPostJson<FirmwareAbInspectReport>("/api/v1/system/firmware-ab/inspect", params);
export const flashFirmwareAb = (body: FirmwareAbFlashRequest, options?: ApiRequestOptions) =>
  apiPostJson<{ ok: boolean; started: boolean; status: string; targetSlot: string; partitions: number }>(
    "/api/v1/system/firmware-ab/flash",
    body,
    options
  );
export const switchFirmwareAb = (body: FirmwareAbSwitchRequest, options?: ApiRequestOptions) =>
  apiPostJson<{ ok: boolean; rebooting: boolean }>("/api/v1/system/firmware-ab/switch", body, options);
export const confirmFirmwareAbSlot = () => apiPostJson<{ ok: boolean }>("/api/v1/system/firmware-ab/confirm", {});

function normalizeFirmwareUploadFilename(raw: string): string {
  const trimmed = raw.trim();
  if (/^[A-Za-z0-9][A-Za-z0-9._-]*\.zip$/.test(trimmed) && !trimmed.includes("..") && trimmed.length <= 128) {
    return trimmed;
  }
  const cleaned = trimmed.replace(/\.zip$/i, "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/\.{2,}/g, ".").replace(/^[._-]+/, "");
  return `${(cleaned || "firmware-upload").slice(0, 124)}.zip`;
}

export function uploadFirmwareAbZip(
  file: File,
  onProgress: (pct: number, loaded: number, total: number) => void
): Promise<FirmwareUploadResponse> {
  return new Promise<FirmwareUploadResponse>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const { csrfToken } = useAuthStore.getState();
    xhr.open("POST", "/api/v1/system/firmware-ab/upload", true);
    xhr.withCredentials = true;
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.setRequestHeader("X-Firmware-Filename", normalizeFirmwareUploadFilename(file.name));
    xhr.setRequestHeader("X-QM-CSRF", csrfToken || "1");
    xhr.upload.onprogress = (ev) => {
      const total = ev.lengthComputable && ev.total > 0 ? ev.total : file.size;
      const pct = total > 0 ? Math.min(100, Math.round((ev.loaded / total) * 100)) : 0;
      onProgress(pct, ev.loaded, total);
    };
    xhr.onload = () => {
      const text = xhr.responseText || "";
      if (xhr.status === 401) {
        useWsStore.getState().disconnect();
        useAuthStore.getState().clearAuth();
        if (window.location.hash !== "#/login") window.location.hash = "#/login";
        reject(new ApiError(401, "Session expired"));
        return;
      }
      let parsed: Record<string, unknown> | undefined;
      try {
        const raw = JSON.parse(text) as unknown;
        if (raw && typeof raw === "object") parsed = raw as Record<string, unknown>;
      } catch {
        // handled below
      }
      if (xhr.status >= 200 && xhr.status < 300 && parsed) {
        onProgress(100, file.size, file.size);
        resolve(parsed as unknown as FirmwareUploadResponse);
        return;
      }
      const msg = (typeof parsed?.error === "string" && parsed.error) || (typeof parsed?.message === "string" && parsed.message) || `HTTP ${xhr.status}`;
      reject(new ApiError(xhr.status, msg, parsed));
    };
    xhr.onerror = () => reject(new ApiError(0, "Network error while uploading firmware archive"));
    xhr.onabort = () => reject(new ApiError(0, "Firmware upload aborted"));
    xhr.send(file);
  });
}

// Pure-Rust admin endpoints (system, SSH access, processes)
export const getAdminSystem = <T = AdminSystemResponse>() => apiFetch<T>("/api/v1/admin/system");
export const saveAdminSystem = (body: AdminSystemSaveReq) => apiPostJson<Record<string, unknown>>("/api/v1/admin/system", body);
export const getAdminTimezones = <T = AdminTimezonesResponse>() => apiFetch<T>("/api/v1/admin/system/timezones");
export const getAdminAccess = <T = AdminAccessResponse>() => apiFetch<T>("/api/v1/admin/access");
export const saveAdminDropbear = (body: AdminDropbearSaveReq, options?: ApiRequestOptions) => apiPostJson<Record<string, unknown>>("/api/v1/admin/access/dropbear", body, options);
export const addAdminSshKey = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/access/keys", body);
export const deleteAdminSshKey = (body: Record<string, unknown>, options?: ApiRequestOptions) => apiDeleteJson<Record<string, unknown>>("/api/v1/admin/access/keys", body, options);
export const getAdminProcesses = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/processes");
export const signalAdminProcess = (body: Record<string, unknown>, options?: ApiRequestOptions) => apiPostJson<Record<string, unknown>>("/api/v1/admin/processes/signal", body, options);

export interface UsbGadgetInfo {
  present: boolean;
  udc: string;
  activeFunctions: string[];
  availableFunctions: string[];
  activeMode: string;
  supportedModes: string[];
  adbEnabled: boolean;
  preservedSlots: string[];
  configuredMode?: string | null;
}

export interface UsbGadgetStatusResponse extends UsbGadgetInfo {
  status: string;
  usbGadget: UsbGadgetInfo;
}

export const getUsbGadgetStatus = () => apiFetch<UsbGadgetStatusResponse>("/api/v1/system/usb-gadget");
export const setUsbGadgetMode = (body: { mode: string }) =>
  apiPutJson<UsbGadgetStatusResponse>("/api/v1/system/usb-gadget", body);
