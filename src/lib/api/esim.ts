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
  reason: string | null;
  profiles: EsimProfile[];
  pendingNotifications: number;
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
  notificationsPending: number;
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
  notificationsPending: number;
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

export const setEsimNickname = (body: EsimNicknameReq) =>
  apiPostJson<EsimActionResponse>("/api/v1/cellular/esim/nickname", body);

export const deleteEsimProfile = (iccid: string, slot?: number) => {
  const qs = slot ? `?slot=${slot}` : "";
  return apiDeleteJson<EsimActionResponse>(`/api/v1/cellular/esim/profiles/${encodeURIComponent(iccid)}${qs}`);
};
