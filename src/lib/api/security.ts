import type { AuthStateResponse } from "@/types/cellcore";
import { apiDeleteJson, apiFetch, apiPostJson, apiPutJson } from "./client";

export interface TotpStatusResponse {
  status?: string;
  enabled: boolean;
  pending: boolean;
  algorithm: string;
  digits: number;
  periodSecs: number;
  recoveryCodesRemaining: number;
  enrolledAt: number | null;
  stepUpActive: boolean;
  stepUpTtlSecs: number;
  /** Seconds until another code is looked at after too many wrong ones; 0 when not locked. */
  lockedForSecs?: number;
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
  apiPostJson<{ status?: string; revokedTokens?: number; tokenRevocationPersisted?: boolean; warning?: string }>("/api/v1/system/password", body);

export const getTotpStatus = () => apiFetch<TotpStatusResponse>("/api/v1/auth/totp/status");
export const setupTotp = (body: { algorithm?: "SHA1" | "SHA256"; issuer?: string; account?: string } = {}) =>
  apiPostJson<TotpSetupResponse>("/api/v1/auth/totp/setup", body);
export const verifyTotp = (code: string) =>
  apiPostJson<{
    status?: string;
    enabled: boolean;
    stepUpActive: boolean;
    usedRecoveryCode?: boolean;
    recoveryCodesRemaining?: number;
  }>("/api/v1/auth/totp/verify", { code });
/** A new set of recovery codes, shown once; the old ones stop working. */
export const renewTotpRecoveryCodes = (code: string) =>
  apiPostJson<{ recoveryCodes: string[] }>("/api/v1/auth/totp/recovery-codes", { code });
export const disableTotp = (body: { code: string; confirm?: string }) =>
  apiPostJson<{ status?: string; enabled: boolean }>("/api/v1/auth/totp/disable", body);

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
