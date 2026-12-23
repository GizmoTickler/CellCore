import { useAuthStore } from "@/stores/auth-store";
import { useFailoverOverrideStore } from "@/stores/failover-override-store";
import { useTotpStore } from "@/stores/totp-store";
import { useWsStore } from "@/stores/ws-store";

export class ApiError extends Error {
  status: number;
  /** Parsed JSON error body, when the server sent one (e.g. `confirm` on HTTP 428). */
  data?: Record<string, unknown>;
  constructor(status: number, message: string, data?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

export type ApiRequestOptions = RequestInit & {
  skipAuthRedirect?: boolean;
  skipTotpPrompt?: boolean;
  skipConfirmPrompt?: boolean;
  skipFailoverPrompt?: boolean;
  totpCode?: string;
};

const NO_CODE = "Nothing was done: this needs a two-step verification code";
const stepUpReason = (tried: string | undefined, data: Record<string, unknown>) =>
  tried ? "That code was not accepted. Enter the one shown now." : typeof data.message === "string" ? data.message : undefined;

async function executeFetch<T>(path: string, options: ApiRequestOptions): Promise<T> {
  const { skipAuthRedirect, skipTotpPrompt, skipConfirmPrompt, skipFailoverPrompt, totpCode, headers: extraHeaders, ...rest } = options;
  const { csrfToken } = useAuthStore.getState();

  const headers = new Headers(extraHeaders);
  headers.set("X-QM-CSRF", csrfToken || "1");
  if (totpCode) headers.set("X-CellCore-Totp", totpCode);
  if (rest.body && typeof rest.body === "string" && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(path, {
    credentials: "same-origin",
    cache: "no-store",
    ...rest,
    headers,
  });

  if (res.status === 401 && !skipAuthRedirect) {
    useWsStore.getState().disconnect();
    useAuthStore.getState().clearAuth();
    if (window.location.hash !== "#/login") {
      window.location.hash = "#/login";
    }
    throw new ApiError(401, "Session expired");
  }

  const text = await res.text();
  if (!res.ok) {
    let msg = text || `HTTP ${res.status}`;
    let data: Record<string, unknown> | undefined;
    try {
      const parsed = JSON.parse(text) as { error?: string; message?: string };
      if (parsed && typeof parsed === "object") data = parsed as Record<string, unknown>;
      if (parsed?.error) msg = parsed.error;
      else if (parsed?.message) msg = parsed.message;
    } catch {
      const trimmed = text.trimStart();
      if (/^<!doctype\s+html|^<html\b/i.test(trimmed)) {
        msg = `HTTP ${res.status} (${path})`;
      } else if (trimmed.length > 240) {
        msg = `${trimmed.slice(0, 240)}…`;
      }
    }

    if (res.status === 403 && data?.error === "totp_required") {
      if (!skipTotpPrompt) {
        const code = await useTotpStore.getState().requestCode(path, stepUpReason(totpCode, data));
        if (code) return executeFetch<T>(path, { ...options, totpCode: code });
      }
      msg = NO_CODE;
    }

    const confirmRequired =
      typeof data?.confirm === "string" && data.confirm.length > 0
        ? data.confirm
        : typeof data?.requiredConfirm === "string" && data.requiredConfirm.length > 0
          ? data.requiredConfirm
          : null;
    if (res.status === 428 && confirmRequired && !skipConfirmPrompt) {
      const phrase = await useTotpStore.getState().requestConfirmPhrase(path, confirmRequired, msg);
      if (phrase) {
        if (typeof rest.body === "string") {
          let nextBody: Record<string, unknown> = {};
          try {
            const parsedBody = JSON.parse(rest.body) as unknown;
            if (parsedBody && typeof parsedBody === "object" && !Array.isArray(parsedBody)) {
              nextBody = parsedBody as Record<string, unknown>;
            }
          } catch {
            // default empty object
          }
          return executeFetch<T>(path, {
            ...options,
            body: JSON.stringify({ ...nextBody, confirm: phrase }),
            skipConfirmPrompt: true,
          });
        }
        const sep = path.includes("?") ? "&" : "?";
        return executeFetch<T>(`${path}${sep}confirm=${encodeURIComponent(phrase)}`, {
          ...options,
          skipConfirmPrompt: true,
        });
      }
    }

    if (res.status === 409 && data?.code === "failover_active" && !skipFailoverPrompt) {
      const failover =
        data.failover && typeof data.failover === "object"
          ? (data.failover as Record<string, unknown>)
          : undefined;
      const confirmed = await useFailoverOverrideStore.getState().requestOverride(path, msg, failover);
      if (confirmed) {
        if (typeof rest.body === "string") {
          let nextBody: Record<string, unknown> = {};
          try {
            const parsedBody = JSON.parse(rest.body) as unknown;
            if (parsedBody && typeof parsedBody === "object" && !Array.isArray(parsedBody)) {
              nextBody = parsedBody as Record<string, unknown>;
            }
          } catch {
            // default empty object
          }
          return executeFetch<T>(path, {
            ...options,
            body: JSON.stringify({ ...nextBody, force: true }),
            skipFailoverPrompt: true,
          });
        }
        const sep = path.includes("?") ? "&" : "?";
        return executeFetch<T>(`${path}${sep}force=true`, {
          ...options,
          skipFailoverPrompt: true,
        });
      }
    }

    throw new ApiError(res.status, msg, data);
  }

  if (!text.trim()) return {} as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    return { raw: text } as T;
  }
}

export async function apiFetch<T = unknown>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  return executeFetch<T>(path, options);
}

/** Text and file downloads: the same session, error text and TOTP step-up handling as JSON calls. */
async function fetchRaw(path: string, options: ApiRequestOptions): Promise<Response> {
  const { skipAuthRedirect, skipTotpPrompt, skipConfirmPrompt: _c, skipFailoverPrompt: _f, totpCode, headers: extra, ...rest } = options;
  const headers = new Headers(extra);
  headers.set("X-QM-CSRF", useAuthStore.getState().csrfToken || "1");
  if (totpCode) headers.set("X-CellCore-Totp", totpCode);
  const res = await fetch(path, { credentials: "same-origin", cache: "no-store", ...rest, headers });
  if (res.ok) return res;
  if (res.status === 401 && !skipAuthRedirect) {
    useWsStore.getState().disconnect();
    useAuthStore.getState().clearAuth();
    if (window.location.hash !== "#/login") window.location.hash = "#/login";
    throw new ApiError(401, "Session expired");
  }
  let data: Record<string, unknown> | undefined;
  try {
    data = (await res.json()) as Record<string, unknown>;
  } catch {
    /* not a JSON error body */
  }
  if (res.status === 403 && data?.error === "totp_required") {
    if (!skipTotpPrompt) {
      const code = await useTotpStore.getState().requestCode(path, stepUpReason(totpCode, data));
      if (code) return fetchRaw(path, { ...options, totpCode: code });
    }
    throw new ApiError(res.status, NO_CODE, data);
  }
  const msg = typeof data?.error === "string" ? data.error : typeof data?.message === "string" ? data.message : `HTTP ${res.status} (${path})`;
  throw new ApiError(res.status, msg, data);
}

export async function apiFetchText(path: string, options: ApiRequestOptions = {}): Promise<string> {
  return (await fetchRaw(path, options)).text();
}

export async function apiFetchBlob(path: string, options: ApiRequestOptions = {}): Promise<Blob> {
  return (await fetchRaw(path, options)).blob();
}

export function apiPostJson<T = unknown>(path: string, body: unknown = {}, options: ApiRequestOptions = {}): Promise<T> {
  return apiFetch<T>(path, { ...options, method: "POST", body: JSON.stringify(body) });
}

export function apiPutJson<T = unknown>(path: string, body: unknown = {}, options: ApiRequestOptions = {}): Promise<T> {
  return apiFetch<T>(path, { ...options, method: "PUT", body: JSON.stringify(body) });
}

export function apiDeleteJson<T = unknown>(path: string, body?: unknown, options: ApiRequestOptions = {}): Promise<T> {
  return apiFetch<T>(path, {
    ...options,
    method: "DELETE",
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

export function openApiEventSource(path: string): EventSource {
  return new EventSource(path, { withCredentials: true });
}

export function openApiWebSocket(path: string): WebSocket {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return new WebSocket(`${proto}//${window.location.host}${path}`);
}
