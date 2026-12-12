import { apiDeleteJson, apiFetch, apiFetchText, apiPostJson, openApiWebSocket } from "./client";

export const openTelemetryWs = () => openApiWebSocket("/api/v1/ws");
export const getMetricsText = () => apiFetchText("/api/v1/metrics");

export const getDiagnosticsHealth = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/diagnostics/health");
export const getDiagnosticsSnapshot = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/diagnostics/snapshot");

export const getLinkwatch = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/diagnostics/linkwatch");
export const saveLinkwatch = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/diagnostics/linkwatch", body);

export const getLatency = <T = Record<string, unknown>>(params = "") =>
  apiFetch<T>(`/api/v1/diagnostics/latency${params}`);
export const saveLatencyConfig = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/diagnostics/latency", body);

export const getSpeedtestServers = <T = Record<string, unknown>>(refresh = false) =>
  apiFetch<T>(refresh ? "/api/v1/speedtest/servers?refresh=1" : "/api/v1/speedtest/servers");
export const startSpeedtest = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/speedtest/start", body);
export const stopSpeedtest = () => apiPostJson<Record<string, unknown>>("/api/v1/speedtest/stop", {});
export const getSpeedtestHistory = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/speedtest/history");
export const clearSpeedtestHistory = () => apiDeleteJson<Record<string, unknown>>("/api/v1/speedtest/history");

export const getSmsInbox = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/sms");
export const sendSmsMessage = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/sms", body);
export const deleteSmsMessage = (body: Record<string, unknown>) => apiDeleteJson<Record<string, unknown>>("/api/v1/sms", body);

export const getEvents = <T = Record<string, unknown>>(params = "") => apiFetch<T>(`/api/v1/events${params}`);
export interface NotifyTestResult {
  sink: string;
  ok: boolean;
  error?: string | null;
}

export interface NotifyTestResponse {
  status?: string;
  results?: NotifyTestResult[];
}

export const getNotifyConfig = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/notify");
export const saveNotifyConfig = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/notify", body);
export const testNotify = (body: Record<string, unknown> = {}) => apiPostJson<NotifyTestResponse>("/api/v1/notify/test", body);

export const startDiagJob = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/diag/run", body);
export const getDiagJob = <T = Record<string, unknown>>(id: string) =>
  apiFetch<T>(`/api/v1/admin/diag/jobs/${encodeURIComponent(id)}`);
export const cancelDiagJob = (id: string) =>
  apiDeleteJson<Record<string, unknown>>(`/api/v1/admin/diag/jobs/${encodeURIComponent(id)}`);
