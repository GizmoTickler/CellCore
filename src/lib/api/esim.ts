import { apiDeleteJson, apiFetch, apiPostJson } from "./client";

export interface EsimProfile {
  iccid: string;
  isdpAid: string;
  profileState: "enabled" | "disabled" | string;
  profileNickname?: string | null;
  serviceProviderName?: string | null;
  profileName?: string | null;
  profileClass?: string;
}

export interface EsimStatusResponse {
  status: string;
  supported: boolean;
  euiccPresent: boolean;
  slot: number;
  eid: string | null;
  svn: string | null;
  /** Why there is nothing to manage, or what could not be read. */
  reason: string | null;
  profiles: EsimProfile[];
  /** Null when the card did not tell. */
  pendingNotifications: number | null;
  slots: EsimSlot[];
}

export interface EsimSlot {
  slot: number;
  card: "present" | "absent" | "unknown" | string;
  /** Only the card in the slot in use can be managed. */
  active: boolean;
  euicc: boolean;
}

export interface EsimNotificationsResponse {
  status: string;
  slot: number;
  flushed: number;
  pending: number;
  errors: string[];
}

export interface EsimDownloadReq {
  activationCode: string;
  confirmationCode?: string;
  slot?: number;
}

export interface EsimDownloadResponse {
  status: string;
  slot: number;
  transactionId: string;
  smdpAddress: string;
  iccid?: string | null;
  profileName?: string | null;
  serviceProviderName?: string | null;
  isdpAid?: string | null;
  notificationsFlushed: number;
  /** Null: not known, or sent later because the link restarts with the new profile. */
  notificationsPending: number | null;
}

export interface EsimToggleReq {
  iccid: string;
  slot?: number;
  refresh?: boolean;
  force?: boolean;
}

export interface EsimNicknameReq {
  iccid: string;
  nickname: string;
  slot?: number;
}

export interface EsimActionResponse {
  status: string;
  action: string;
  slot: number;
  iccid: string;
  nickname?: string | null;
  refresh?: boolean | null;
  notificationsFlushed: number;
  /** Null: not known, or sent later because the link restarts with the new profile. */
  notificationsPending: number | null;
}

export const getEsimStatus = (slot?: number) => {
  const qs = slot ? `?slot=${slot}` : "";
  return apiFetch<EsimStatusResponse>(`/api/v1/cellular/esim${qs}`);
};

export const downloadEsimProfile = (body: EsimDownloadReq) =>
  apiPostJson<EsimDownloadResponse>("/api/v1/cellular/esim/download", body);

export const enableEsimProfile = (body: EsimToggleReq) =>
  apiPostJson<EsimActionResponse>("/api/v1/cellular/esim/enable", body);

export const disableEsimProfile = (body: EsimToggleReq) =>
  apiPostJson<EsimActionResponse>("/api/v1/cellular/esim/disable", body);

export const sendEsimNotifications = (slot?: number) => {
  const qs = slot ? `?slot=${slot}` : "";
  return apiPostJson<EsimNotificationsResponse>(`/api/v1/cellular/esim/notifications${qs}`, {});
};

export const setEsimNickname = (body: EsimNicknameReq) =>
  apiPostJson<EsimActionResponse>("/api/v1/cellular/esim/nickname", body);

export const deleteEsimProfile = (iccid: string, slot?: number) => {
  const qs = slot ? `?slot=${slot}` : "";
  return apiDeleteJson<EsimActionResponse>(`/api/v1/cellular/esim/profiles/${encodeURIComponent(iccid)}${qs}`);
};
