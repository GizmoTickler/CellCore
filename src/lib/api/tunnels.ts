import { apiDeleteJson, apiFetch, apiPostJson } from "./client";

export const getWarpStatus = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/vpn/warp");
export const getWarpAccount = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/vpn/warp/account");
export const registerWarp = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/warp/register", body);
export const setWarpLicense = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/warp/license", body);
export const setWarpTeams = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/warp/teams", body);
export const installWarp = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/warp/install", body);
export const setWarpConnection = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/warp/connection", body);
export const saveWarpPolicy = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/warp/policy", body);
export const removeWarp = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/warp/remove", body);

export const getTailscaleStatus = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/vpn/tailscale");
export const setTailscaleService = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/tailscale/service", body);
export const loginTailscale = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/tailscale/login", body);
export const logoutTailscale = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/tailscale/logout", body);
export const saveTailscaleSettings = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/tailscale/settings", body);

export const getCloudflaredStatus = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/vpn/cloudflared");
export const saveCloudflaredConfig = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/cloudflared/config", body);
export const setCloudflaredService = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/cloudflared/service", body);
export const installCloudflared = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/cloudflared/install", body);
export const removeCloudflared = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/cloudflared/remove", body);

export const getVpnPackages = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/vpn/packages");
export const runVpnPackageAction = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/vpn/packages", body);

export interface WireGuardPeerView {
  publicKey: string;
  hasPresharedKey: boolean;
  endpoint?: string | null;
  liveEndpoint?: string | null;
  allowedIps: string[];
  persistentKeepalive: number;
  lastHandshake?: number | null;
  handshakeAge?: number | null;
  rxBytes: number;
  txBytes: number;
}

export interface WireGuardTunnelView {
  id: string;
  name: string;
  enabled: boolean;
  hasPrivateKey: boolean;
  publicKey: string;
  addresses: string[];
  mtu: number;
  listenPort: number;
  liveListenPort?: number | null;
  fwmark: number;
  routingMode: "split" | "full_tunnel" | string;
  masquerade?: boolean;
  up: boolean;
  rxBytes: number;
  txBytes: number;
  peers: WireGuardPeerView[];
  exportedConf: string;
}

export interface WireGuardStatusResponse {
  status: string;
  kernelAvailable: boolean;
  maxTunnels: number;
  validIds: string[];
  tunnels: WireGuardTunnelView[];
}

export interface WireGuardMutateResponse {
  /** What an imported file asked for that is not carried over. */
  notes?: string[];
  status: string;
  privateKey?: string;
  publicKey?: string;
  tunnel?: WireGuardTunnelView;
}

export const getWireGuardStatus = () => apiFetch<WireGuardStatusResponse>("/api/v1/vpn/wireguard");
export const mutateWireGuard = (body: Record<string, unknown>) =>
  apiPostJson<WireGuardMutateResponse>("/api/v1/vpn/wireguard", body);
export const toggleWireGuard = (id: string, enabled: boolean) =>
  apiPostJson<{ status: string; tunnel: WireGuardTunnelView }>(
    `/api/v1/vpn/wireguard/${encodeURIComponent(id)}/toggle`,
    { enabled }
  );
export const deleteWireGuard = (id: string) =>
  apiDeleteJson<{ status: string; id: string }>(`/api/v1/vpn/wireguard/${encodeURIComponent(id)}`);
