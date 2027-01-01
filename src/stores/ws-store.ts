import { create } from "zustand";
import { getAuthStatus, getBootstrap, getSpeedtestHistory, openTelemetryWs } from "@/lib/api";
import { createHydrateGate } from "@/lib/hydrate-gate.ts";
import { HIDDEN_PAUSE_AFTER_MS, mayPauseWhenHidden, wakeAction } from "@/lib/visibility-policy.ts";
import { useAuthStore } from "./auth-store";
import { useGatewayStore } from "./gateway-store";
import { useObsStore } from "./obs-store";
import { useRevertStore } from "./revert-store";
import {
  applyBootstrapPayload,
  applyWsFrame,
  INITIAL_SPEEDTEST,
  type AbFlashProgress,
  type WsStoreWithAbFlash,
} from "./ws-merge";
export type { AbFlashProgress };
import type {
  BootstrapPayload,
  SpeedtestLiveState,
  SpeedtestRun,
  WsStoreState,
} from "@/types/cellcore";

let socket: WebSocket | null = null;
let reconnectTimer: number | null = null;
let lastHydrateAt = 0;
let watchdog: number | null = null;
let everOpened = false;
let fastRfWanted = false;
let consecutiveFailures = 0;
let wakeVisibilityHandler: (() => void) | null = null;
let wakeOnlineHandler: (() => void) | null = null;
let pageHideHandler: (() => void) | null = null;
let pageShowHandler: (() => void) | null = null;
let hiddenPauseTimer: number | null = null;
let telemetryHolds = 0;

/**
 * Keep the telemetry socket open while the tab is hidden (Antenna Aim with voice guidance, a
 * tracked reboot or update). Returns the release function.
 */
export function holdTelemetry(): () => void {
  telemetryHolds += 1;
  let released = false;
  return () => {
    if (released) return;
    released = true;
    telemetryHolds = Math.max(0, telemetryHolds - 1);
  };
}

const BACKOFF_STEPS_MS = [1_000, 2_000, 4_000, 10_000];

/**
 * The daemon pushes traffic frames every second. A frozen or unreachable gateway does not close
 * the TCP connection, so "connected" alone would keep claiming LIVE forever: after
 * STALE_AFTER_MS without any frame the UI says the data is stale, and after RECONNECT_AFTER_MS
 * the socket is dropped and re-opened (a half-open connection never recovers on its own).
 */
export const STALE_AFTER_MS = 8_000;
export const RECONNECT_AFTER_MS = 20_000;

export const useWsStore = create<WsStoreWithAbFlash>((set, get) => ({
  status: "disconnected",
  lastFrameAt: null,
  stale: false,
  // Unknown until the gateway reports it; never a made-up number.
  version: "",
  paused: false,
  modem: null,
  signalHistory: { rsrp: [], sinr: [] },
  rsrqHistory: [],
  traffic: {
    primaryIface: "rmnet_data1",
    primaryState: "up",
    rxBps: 0,
    txBps: 0,
    rxPps: 0,
    txPps: 0,
    rxTotalBytes: 0,
    txTotalBytes: 0,
    lanIface: "eth0",
    lanState: "up",
    lanRxBps: 0,
    lanTxBps: 0,
    lanRxTotalBytes: 0,
    lanTxTotalBytes: 0,
    interfaces: [],
    history: [],
  },
  dataUsage: null,
  usageSummary: null,
  ping: null,
  pingHistory: [],
  memory: null,
  sessionUptime: null,
  deviceUptime: null,
  internals: null,
  settings: null,
  speedtest: { ...INITIAL_SPEEDTEST },
  speedtestHistory: [],
  abFlash: null,
  antennaAlign: null,
  alerts: [],
  hydrated: false,

  resetSpeedtest: () => set({ speedtest: { ...INITIAL_SPEEDTEST } }),
  setAntennaAlign: (antennaAlign) => set({ antennaAlign }),
  setInternals: (internals) => set({ internals }),
  setDataUsage: (dataUsage) => set({ dataUsage, usageSummary: dataUsage.usageSummary ?? null }),
  setSettings: (settings) => set({ settings }),
  dismissAlert: (index) => set((s) => ({ alerts: s.alerts.filter((_, i) => i !== index) })),
  clearAlerts: () => set({ alerts: [] }),

  sendWsCommand: (payload) => {
    // Remembered, so a reconnect asks for the fast readings again while the antenna page is open.
    if (payload.action === "set_fast_rf") fastRfWanted = payload.enabled === true;
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify(payload));
    }
  },

  refreshSpeedtestHistory: async () => {
    try {
      const res = await getSpeedtestHistory<{ live?: SpeedtestLiveState; history?: SpeedtestRun[] }>();
      set((s) => ({
        speedtest: res.live ?? s.speedtest,
        speedtestHistory: Array.isArray(res.history) ? res.history : s.speedtestHistory,
      }));
    } catch (err) {
      console.warn("[ws] speedtest history refresh failed", err);
    }
  },

  // A speculative call runs in parallel with the session check at boot. The gate makes a real
  // call that arrives meanwhile wait for it and, if it failed, run its own request, so a failed
  // speculative attempt can never leave the signed-in console un-hydrated.
  hydrateBootstrap: (opts) => hydrateGate(Boolean(opts?.speculative)),

  connect: () => {
    if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) {
      return;
    }
    if (reconnectTimer != null) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }

    set({ status: "connecting", paused: false });
    startWatchdog(get, set);
    attachWakeListeners(get, set);

    try {
      // Authenticate via the HttpOnly SameSite=Strict qm_session cookie instead of leaking tokens into WS URLs.
      const ws = openTelemetryWs();
      socket = ws;

      ws.onopen = () => {
        if (socket !== ws) return;
        const isReconnect = everOpened;
        everOpened = true;
        consecutiveFailures = 0;
        set({ status: "connected", lastFrameAt: Date.now(), stale: false });
        // Catch up on events / failover state and full telemetry missed while disconnected.
        useObsStore.getState().startAssurancePolling();
        void useObsStore.getState().load();
        if (fastRfWanted) ws.send(JSON.stringify({ action: "set_fast_rf", enabled: true }));
        if (isReconnect && Date.now() - lastHydrateAt > 1_500) {
          void get().hydrateBootstrap();
        }
      };

      ws.onmessage = (ev) => {
        if (socket !== ws) return;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(String(ev.data));
        } catch {
          return;
        }
        applyWsFrame(msg, Date.now(), get, set);
      };

      ws.onerror = () => {
        if (socket !== ws) return;
        set({ status: "error" });
      };

      ws.onclose = (ev) => {
        if (socket !== ws) return;
        socket = null;
        useObsStore.getState().stopAssurancePolling();
        consecutiveFailures += 1;
        set({ status: "disconnected" });

        const scheduleReconnect = () => {
          if (reconnectTimer != null || !useAuthStore.getState().authenticated) return;
          const step = BACKOFF_STEPS_MS[Math.min(consecutiveFailures - 1, BACKOFF_STEPS_MS.length - 1)];
          const jitter = Math.round(step * (0.8 + Math.random() * 0.4));
          reconnectTimer = window.setTimeout(() => {
            reconnectTimer = null;
            if (useAuthStore.getState().authenticated) get().connect();
          }, jitter);
        };

        if (!useAuthStore.getState().authenticated) return;

        // Immediately verify auth on policy/unauth close (1008/4401) or by the 2nd consecutive failure
        // so expired sessions don't spin through backoff retries and rotated CSRF tokens resync cleanly.
        const isAuthClose = ev.code === 1008 || ev.code === 4401;
        if (isAuthClose || consecutiveFailures >= 2) {
          void getAuthStatus()
            .then((res) => {
              const ok = Boolean(res?.authenticated || res?.state === "valid");
              if (!ok) {
                get().disconnect();
                useAuthStore.getState().clearAuth();
                if (window.location.hash !== "#/login") {
                  window.location.hash = "#/login";
                }
              } else {
                if (res?.csrfToken) {
                  useAuthStore.getState().setAuthenticated(true, res.csrfToken);
                }
                scheduleReconnect();
              }
            })
            .catch((err) => {
              // Network/gateway unreachable (not a 401): keep backing off and retrying.
              console.warn("[ws] auth status check failed during reconnect", err);
              scheduleReconnect();
            });
        } else {
          scheduleReconnect();
        }
      };
    } catch (err) {
      console.warn("[ws] failed to open telemetry websocket", err);
      set({ status: "error" });
    }
  },

  disconnect: () => {
    everOpened = false;
    consecutiveFailures = 0;
    useObsStore.getState().stopAssurancePolling();
    detachWakeListeners();
    clearHiddenPause();
    if (watchdog != null) {
      window.clearInterval(watchdog);
      watchdog = null;
    }
    if (reconnectTimer != null) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (socket) {
      const ws = socket;
      socket = null;
      ws.close();
    }
    set({ status: "disconnected", stale: false, paused: false });
  },
}));

/**
 * One bootstrap request. Resolves true when the store was hydrated from the answer. For a
 * speculative call a failure (a 401 is an ordinary "not signed in") must not mark the store
 * as hydrated; a real call always ends hydrated so the console never waits forever.
 */
const hydrateGate = createHydrateGate(async (speculative) => {
  const set = useWsStore.setState;
  try {
    const boot = await getBootstrap<BootstrapPayload>();
    lastHydrateAt = Date.now();
    set((state) => applyBootstrapPayload(state, boot));
    // Gateway-wide state the bootstrap carries: the first-run marker, safe mode, a change on trial.
    useGatewayStore.getState().ingest(boot);
    if (boot && ("pendingRevert" in boot || "recoveryBlocked" in boot)) {
      useRevertStore.getState().ingest(boot);
    }
    void useRevertStore.getState().refresh();
    void useObsStore.getState().load();
    return true;
  } catch (err) {
    if (!speculative) {
      console.warn("[ws] bootstrap hydration failed", err);
      set({ hydrated: true });
    }
    return false;
  }
});

function clearHiddenPause() {
  if (hiddenPauseTimer != null) {
    window.clearTimeout(hiddenPauseTimer);
    hiddenPauseTimer = null;
  }
}

/**
 * Close the socket because nobody is looking. Unlike `disconnect` this keeps the wake listeners,
 * so the next visibility or pageshow event resumes the stream. The socket is detached before it is
 * closed, so its close handler does not count a failure or schedule a retry.
 */
function pauseSocket(get: () => WsStoreWithAbFlash, set: (p: Partial<WsStoreWithAbFlash>) => void) {
  clearHiddenPause();
  useObsStore.getState().stopAssurancePolling();
  if (reconnectTimer != null) {
    window.clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (watchdog != null) {
    window.clearInterval(watchdog);
    watchdog = null;
  }
  if (socket) {
    const ws = socket;
    socket = null;
    try {
      ws.close();
    } catch {
      /* ignore */
    }
  }
  if (!get().paused) set({ status: "disconnected", stale: false, paused: true });
}

function backgroundWork(s: WsStoreWithAbFlash) {
  return {
    speedtestRunning: Boolean(s.speedtest?.running),
    alignActive: telemetryHolds > 0,
    gatewayActionPending: Boolean(s.abFlash?.running),
  };
}

function handleWake(get: () => WsStoreWithAbFlash, set: (p: Partial<WsStoreWithAbFlash>) => void) {
  clearHiddenPause();
  if (!useAuthStore.getState().authenticated) return;
  if (reconnectTimer != null) {
    window.clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }

  const s = get();
  const frameAge = s.lastFrameAt != null ? Date.now() - s.lastFrameAt : Infinity;
  const action = wakeAction({
    socketOpen: socket != null && socket.readyState === WebSocket.OPEN,
    socketConnecting: socket != null && socket.readyState === WebSocket.CONNECTING,
    stale: s.stale,
    frameAgeMs: frameAge,
    staleAfterMs: STALE_AFTER_MS,
  });
  // A stream that delivered a frame moments ago is current: no refetch of the whole bootstrap.
  if (action === "none") {
    if (socket != null && socket.readyState === WebSocket.OPEN) {
      useObsStore.getState().startAssurancePolling();
    }
    return;
  }

  if (action === "reconnect" || action === "redial") {
    if (socket) {
      const dead = socket;
      socket = null;
      try {
        dead.close();
      } catch {
        /* ignore */
      }
    }
    consecutiveFailures = 0;
    set({ status: "disconnected" });
    s.connect();
  }

  // Pull fresh telemetry and observability right away so a phone waking up is current in under a second.
  void s.hydrateBootstrap();
  void useObsStore.getState().load();
}

function attachWakeListeners(get: () => WsStoreWithAbFlash, set: (p: Partial<WsStoreWithAbFlash>) => void) {
  if (wakeVisibilityHandler || wakeOnlineHandler) return;
  wakeVisibilityHandler = () => {
    if (document.visibilityState === "visible") {
      handleWake(get, set);
      return;
    }
    // Hidden: after a grace period stop streaming to a tab nobody is looking at.
    clearHiddenPause();
    const check = () => {
      hiddenPauseTimer = null;
      if (document.visibilityState !== "hidden") return;
      if (mayPauseWhenHidden(backgroundWork(get()))) pauseSocket(get, set);
      // Background work (a running speed test, Antenna Aim) keeps the stream; look again later.
      else hiddenPauseTimer = window.setTimeout(check, HIDDEN_PAUSE_AFTER_MS);
    };
    hiddenPauseTimer = window.setTimeout(check, HIDDEN_PAUSE_AFTER_MS);
  };
  wakeOnlineHandler = () => {
    if (document.visibilityState === "visible") handleWake(get, set);
  };
  // Entering the back/forward cache with an open socket makes the page ineligible for it.
  pageHideHandler = () => {
    if (mayPauseWhenHidden(backgroundWork(get()))) pauseSocket(get, set);
  };
  pageShowHandler = () => {
    if (document.visibilityState === "visible") handleWake(get, set);
  };
  document.addEventListener("visibilitychange", wakeVisibilityHandler);
  window.addEventListener("online", wakeOnlineHandler);
  window.addEventListener("pagehide", pageHideHandler);
  window.addEventListener("pageshow", pageShowHandler);
}

function detachWakeListeners() {
  if (wakeVisibilityHandler) {
    document.removeEventListener("visibilitychange", wakeVisibilityHandler);
    wakeVisibilityHandler = null;
  }
  if (wakeOnlineHandler) {
    window.removeEventListener("online", wakeOnlineHandler);
    wakeOnlineHandler = null;
  }
  if (pageHideHandler) {
    window.removeEventListener("pagehide", pageHideHandler);
    pageHideHandler = null;
  }
  if (pageShowHandler) {
    window.removeEventListener("pageshow", pageShowHandler);
    pageShowHandler = null;
  }
}

function startWatchdog(get: () => WsStoreWithAbFlash, set: (p: Partial<WsStoreWithAbFlash>) => void) {
  if (watchdog != null) return;
  watchdog = window.setInterval(() => {
    const s = get();
    if (s.status !== "connected" || s.lastFrameAt == null) return;
    const age = Date.now() - s.lastFrameAt;
    if (age > STALE_AFTER_MS && !s.stale) set({ stale: true });
    if (age > RECONNECT_AFTER_MS && socket) {
      // Half-open: abandon this socket (its handlers ignore it once `socket` moves on) and redial.
      const dead = socket;
      socket = null;
      try {
        dead.close();
      } catch {
        /* ignore */
      }
      set({ status: "disconnected" });
      s.connect();
    }
  }, 1_000);
}

export type Liveness = { live: boolean; tone: "good" | "warn" | "bad"; label: string };

/** One answer to "is what I see live?" for every badge and status line. */
export function livenessOf(status: WsStoreState["status"], stale: boolean, everConnected: boolean): Liveness {
  if (status === "connected" && !stale) return { live: true, tone: "good", label: "Live" };
  if (status === "connected") return { live: false, tone: "warn", label: "Stale · gateway not responding" };
  if (status === "connecting") return { live: false, tone: "warn", label: everConnected ? "Reconnecting…" : "Connecting…" };
  return { live: false, tone: "bad", label: "Disconnected" };
}

export function useLiveness(): Liveness {
  const status = useWsStore((s) => s.status);
  const stale = useWsStore((s) => s.stale);
  const ever = useWsStore((s) => s.lastFrameAt != null);
  return livenessOf(status, stale, ever);
}
