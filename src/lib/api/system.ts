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
import { ApiError, apiDeleteJson, apiFetch, apiFetchBlob, apiPostJson, apiPutJson } from "./client";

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
export const getSystemOta = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/system/ota");
export const runSystemOta = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/system/ota", body);
export const getSystemSettings = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/system/settings");
export const saveSystemSettings = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/system/settings", body);

export const getFirmwareAbStatus = () => apiFetch<FirmwareAbStatus>("/api/v1/system/firmware-ab");
export const getFirmwareAbStaged = () => apiFetch<{ files: StagedFirmwareFile[] }>("/api/v1/system/firmware-ab/staged");
export const inspectFirmwareAb = (params: {
  path: string;
  scope?: FirmwareAbScope;
  allowProjectMismatch?: boolean;
  allowNoManifest?: boolean;
}) => apiPostJson<FirmwareAbInspectReport>("/api/v1/system/firmware-ab/inspect", params);
export const flashFirmwareAb = (body: FirmwareAbFlashRequest) =>
  apiPostJson<{ ok: boolean; started: boolean; status: string; targetSlot: string; partitions: number }>(
    "/api/v1/system/firmware-ab/flash",
    body
  );
export const switchFirmwareAb = (body: FirmwareAbSwitchRequest) =>
  apiPostJson<{ ok: boolean; rebooting: boolean }>("/api/v1/system/firmware-ab/switch", body);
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

// Admin system, services, cron, processes, software, backup
export const getAdminSystem = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/system");
export const saveAdminSystem = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/system", body);
export const getAdminTimezones = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/system/timezones");
export const getAdminAccess = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/access");
export const saveAdminDropbear = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/access/dropbear", body);
export const addAdminSshKey = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/access/keys", body);
export const deleteAdminSshKey = (body: Record<string, unknown>) => apiDeleteJson<Record<string, unknown>>("/api/v1/admin/access/keys", body);

export const getAdminServices = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/services");
export const runAdminServiceAction = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/services/action", body);
export const getAdminRcLocal = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/services/rc-local");
export const saveAdminRcLocal = (body: Record<string, unknown>) => apiPutJson<Record<string, unknown>>("/api/v1/admin/services/rc-local", body);

export const getAdminCron = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/cron");
export const saveAdminCron = (body: Record<string, unknown>) => apiPutJson<Record<string, unknown>>("/api/v1/admin/cron", body);
export const validateAdminCron = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/cron/validate", body);

export const getAdminProcesses = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/processes");
export const signalAdminProcess = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/processes/signal", body);

export const getAdminSoftware = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/software");
export const getAdminSoftwareAvailable = <T = Record<string, unknown>>(params = "") =>
  apiFetch<T>(`/api/v1/admin/software/available${params}`);
export const getAdminSoftwareInfo = <T = Record<string, unknown>>(pkg: string) =>
  apiFetch<T>(`/api/v1/admin/software/info?package=${encodeURIComponent(pkg)}`);
export const getAdminSoftwareFeeds = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/software/feeds");
export const saveAdminSoftwareFeeds = (body: Record<string, unknown>) => apiPutJson<Record<string, unknown>>("/api/v1/admin/software/feeds", body);
export const updateAdminSoftwareLists = () => apiPostJson<Record<string, unknown>>("/api/v1/admin/software/update", {});
export const checkAdminSoftwareUpdates = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/software/update-check");
export const getSelfUpgradeStatus = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/software/self-upgrade");
export const runSelfUpgrade = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/admin/software/self-upgrade", body);
export const installAdminPackage = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/software/install", body);
export const removeAdminPackage = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/software/remove", body);

export const getAdminBackup = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/backup");
export const downloadAdminBackup = () => apiFetchBlob("/api/v1/admin/backup/download");
export const inspectAdminBackup = (body: BodyInit, headers?: HeadersInit) =>
  apiFetch<Record<string, unknown>>("/api/v1/admin/backup/inspect", { method: "POST", body, headers });
export const restoreAdminBackup = (body: BodyInit, headers?: HeadersInit) =>
  apiFetch<Record<string, unknown>>("/api/v1/admin/backup/restore", { method: "POST", body, headers });
