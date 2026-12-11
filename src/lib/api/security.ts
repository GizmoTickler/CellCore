import type { AuthStateResponse } from "@/types/cellcore";
import { apiDeleteJson, apiFetch, apiPostJson, apiPutJson } from "./client";

export interface TotpStatusResponse {
  enabled: boolean;
  pending: boolean;
  algorithm: string;
  digits: number;
  periodSecs: number;
  recoveryRemaining: number;
  enrolledAt: number | null;
  elevated: boolean;
  elevatedRemainingSecs?: number;
}

export interface TotpSetupResponse {
  secret: string;
  otpauthUri: string;
  algorithm: string;
  digits: number;
  periodSecs: number;
  recoveryCodes: string[];
}

export const getAuthStatus = () => apiFetch<AuthStateResponse>("/api/v1/auth/status", { skipAuthRedirect: true });
export const loginSession = (password: string) =>
  apiPostJson<AuthStateResponse>("/api/v1/auth/login", { password }, { skipAuthRedirect: true });
export const logoutSession = () => apiPostJson<Record<string, unknown>>("/api/v1/auth/logout", {}, { skipAuthRedirect: true });
export const changePassword = (body: { currentPassword: string; newPassword: string }) =>
  apiPostJson<Record<string, unknown>>("/api/v1/system/password", body);

export const getTotpStatus = () => apiFetch<TotpStatusResponse>("/api/v1/auth/totp/status");
export const setupTotp = (body: { algorithm?: "SHA1" | "SHA256" } = {}) =>
  apiPostJson<TotpSetupResponse>("/api/v1/auth/totp/setup", body);
export const verifyTotp = (code: string) =>
  apiPostJson<{ ok: boolean; enabled: boolean; elevated: boolean; usedRecoveryCode?: boolean }>(
    "/api/v1/auth/totp/verify",
    { code }
  );
export const disableTotp = (body: { code: string; confirm?: string }) =>
  apiPostJson<{ ok: boolean; enabled: boolean }>("/api/v1/auth/totp/disable", body);

export const getAcmeStatus = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/system/acme");
export const saveAcmeConfig = (body: Record<string, unknown>) => apiPutJson<Record<string, unknown>>("/api/v1/system/acme", body);
export const deleteAcmeConfig = () => apiDeleteJson<Record<string, unknown>>("/api/v1/system/acme");
export const issueAcmeCert = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/system/acme/issue", body);

export const getSecurityAudit = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/security/audit");
export const applySecurityHarden = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/security/harden", body);

export const getApiTokens = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/security/tokens");
export const createApiToken = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/security/tokens", body);
export const deleteApiToken = (id: string) => apiDeleteJson<Record<string, unknown>>(`/api/v1/security/tokens/${encodeURIComponent(id)}`);

export const getAuditLog = <T = Record<string, unknown>>(params = "") => apiFetch<T>(`/api/v1/audit${params}`);
