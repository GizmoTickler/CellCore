import { create } from "zustand";
import { apiFetch } from "../lib/api";
import { createHydrateGate } from "../lib/hydrate-gate.ts";
import { pickActiveRmnetInterfaces } from "../lib/parsers";
import { mergeModemFrame, replaceEqualDeep } from "../lib/structural-share.ts";
import { HIDDEN_PAUSE_AFTER_MS, mayPauseWhenHidden, wakeAction } from "../lib/visibility-policy.ts";
import { useAuthStore } from "./auth-store";
import { useGatewayStore } from "./gateway-store";
import { useRevertStore } from "./revert-store";
import { useObsStore } from "./obs-store";
import type { FailoverStatus, ObsEvent } from "../types/obs";
import type {
  AntennaAlignState,
  AuthStateResponse,
  BootstrapPayload,
  DataUsageSummary,
  ModemSnapshot,
  PingPoint,
  SignalHistoryPoint,
  SpeedtestLiveState,
  SpeedtestRun,
  TrafficInterfaceStats,
  UptimeTelemetry,
  WsStoreState,
} from "../types/cellcore";

const INITIAL_SPEEDTEST: SpeedtestLiveState = {
  running: false,
  phase: "idle",
  pingMs: null,
  jitterMs: null,
  downloadMbps: null,
  uploadMbps: null,
  dlLatencyIqm: null,
  ulLatencyIqm: null,
  bufferbloatGrade: null,
  packetLoss: null,
  progress: 0,
  samples: [],
};

let socket: WebSocket | null = null;
let reconnectTimer: number | null = null;
let lastHydrateAt = 0;
let watchdog: number | null = null;
let everOpened = false;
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

const SIGNAL_BUCKET_MS = 60_000;
const SIGNAL_HISTORY_CAP = 180;
const BACKOFF_STEPS_MS = [1_000, 2_000, 4_000, 10_000];

function buildLiveSignalPoint(
  chains: (number | null)[] | undefined,
  fallback: number | null | undefined,
  now: number,
  label: string
): SignalHistoryPoint | null {
  const valid = (chains ?? []).filter((v): v is number => v != null && Number.isFinite(v));
  if (valid.length > 0) {
    const avg = Math.round((valid.reduce((a, b) => a + b, 0) / valid.length) * 10) / 10;
    return { ts: now, label, value: avg, chains: chains ?? [] };
  }
  if (fallback != null && Number.isFinite(fallback)) {
    return { ts: now, label, value: Math.round(fallback * 10) / 10, chains: chains ?? [fallback] };
  }
  return null;
}

function appendSignalBucket(
  prev: SignalHistoryPoint[],
  point: SignalHistoryPoint | null
): SignalHistoryPoint[] {
  if (!point) return prev;
  const last = prev[prev.length - 1];
  if (last) {
    const lastMs = last.ts < 1e12 ? last.ts * 1000 : last.ts;
    if (point.ts - lastMs < SIGNAL_BUCKET_MS) {
      return prev;
    }
  }
  return [...prev, point].slice(-SIGNAL_HISTORY_CAP);
}

/**
 * The daemon pushes traffic frames every second. A frozen or unreachable gateway does not close
 * the TCP connection, so "connected" alone would keep claiming LIVE forever: after
 * STALE_AFTER_MS without any frame the UI says the data is stale, and after RECONNECT_AFTER_MS
 * the socket is dropped and re-opened (a half-open connection never recovers on its own).
 */
export const STALE_AFTER_MS = 8_000;
export const RECONNECT_AFTER_MS = 20_000;

function normalizePing(raw: Partial<PingPoint>, fallbackTs = Date.now()): PingPoint {
  const loss = Number(raw.packetLoss ?? raw.packet_loss ?? 0);
  return {
    timestamp: String(raw.timestamp ?? new Date(fallbackTs).toISOString()),
    ts: typeof raw.ts === "number" ? raw.ts : Date.parse(String(raw.timestamp ?? "")) || fallbackTs,
    // An unknown target stays empty; the UI must not name a host the gateway did not report.
    host: raw.host ? String(raw.host) : "",
    latency: Number(raw.latency ?? 0),
    packetLoss: loss,
    packet_loss: loss,
    ok: raw.ok !== false,
  };
}

function normalizeUptime(raw: UptimeTelemetry | null | undefined): UptimeTelemetry | null {
  if (!raw) return null;
  const secs = Number(raw.uptimeSeconds ?? raw.uptime_seconds ?? 0);
  const fmt = String(raw.uptimeFormatted ?? raw.uptime_formatted ?? "--");
  const conn = raw.isConnected ?? raw.is_connected;
  const disc = raw.disconnectCount ?? raw.disconnect_count;
  return {
    ...raw,
    uptimeSeconds: secs,
    uptime_seconds: secs,
    uptimeFormatted: fmt,
    uptime_formatted: fmt,
    isConnected: conn,
    is_connected: conn,
    disconnectCount: disc,
    disconnect_count: disc,
  };
}

function buildTrafficState(
  interfaces: TrafficInterfaceStats[],
  history: BootstrapPayload["traffic"]["history"],
  prev: WsStoreState["traffic"],
  primaryName?: string,
  lanName?: string
): WsStoreState["traffic"] {
  const { primary, lan } = pickActiveRmnetInterfaces(interfaces);
  const effPrimary = interfaces.find((i) => i.name === primaryName) ?? primary;
  const effLan = interfaces.find((i) => i.name === lanName) ?? lan;

  const rxBps = Number(effPrimary?.rx?.bps ?? prev.rxBps ?? 0);
  const txBps = Number(effPrimary?.tx?.bps ?? prev.txBps ?? 0);

  return {
    primaryIface: effPrimary?.name ?? primaryName ?? prev.primaryIface,
    primaryState: effPrimary?.state ?? prev.primaryState,
    rxBps,
    txBps,
    rxPps: Number(effPrimary?.rx?.packetsPerSec ?? effPrimary?.rx?.packets_per_sec ?? 0),
    txPps: Number(effPrimary?.tx?.packetsPerSec ?? effPrimary?.tx?.packets_per_sec ?? 0),
    rxTotalBytes: Number(effPrimary?.rx?.bytesTotal ?? effPrimary?.rx?.bytes_total ?? prev.rxTotalBytes),
    txTotalBytes: Number(effPrimary?.tx?.bytesTotal ?? effPrimary?.tx?.bytes_total ?? prev.txTotalBytes),
    lanIface: effLan?.name ?? lanName ?? prev.lanIface,
    lanState: effLan?.state ?? prev.lanState,
    lanRxBps: Number(effLan?.rx?.bps ?? 0),
    lanTxBps: Number(effLan?.tx?.bps ?? 0),
    lanRxTotalBytes: Number(effLan?.rx?.bytesTotal ?? effLan?.rx?.bytes_total ?? prev.lanRxTotalBytes),
    lanTxTotalBytes: Number(effLan?.tx?.bytesTotal ?? effLan?.tx?.bytes_total ?? prev.lanTxTotalBytes),
    interfaces,
    history,
  };
}

export const useWsStore = create<WsStoreState>((set, get) => ({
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
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify(payload));
    }
  },

  refreshSpeedtestHistory: async () => {
    try {
      const res = await apiFetch<{ live?: SpeedtestLiveState; history?: SpeedtestRun[] }>(
        "/api/v1/speedtest/history"
      );
      set((s) => ({
        speedtest: res.live ?? s.speedtest,
        speedtestHistory: Array.isArray(res.history) ? res.history : s.speedtestHistory,
      }));
    } catch {
      // ignore transient poll errors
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

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const host = window.location.host;
    // Authenticate via the HttpOnly SameSite=Strict qm_session cookie instead of leaking tokens into WS URLs.
    const url = `${proto}//${host}/api/v1/ws`;
    set({ status: "connecting", paused: false });
    startWatchdog(get, set);
    attachWakeListeners(get, set);

    try {
      const ws = new WebSocket(url);
      socket = ws;

      ws.onopen = () => {
        if (socket !== ws) return;
        const isReconnect = everOpened;
        everOpened = true;
        consecutiveFailures = 0;
        set({ status: "connected", lastFrameAt: Date.now(), stale: false });
        // Catch up on events / failover state and full telemetry missed while disconnected.
        void useObsStore.getState().load();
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

        const now = Date.now();
        const ch = String(msg?.channel ?? msg?.type ?? "");

        if (ch === "rf_snapshot" && msg.modem) {
          // A frame may omit identity/thermals/bearers/timeAdvance when unchanged; merge it onto the
          // previous snapshot and share unchanged sub-trees so untouched selectors do not re-render.
          const nextModem = mergeModemFrame(get().modem, msg.modem as Partial<ModemSnapshot>);
          const label = new Date(now).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
          const rsrpPt = buildLiveSignalPoint(nextModem.mimo?.rsrp, nextModem.serving?.rsrp, now, label);
          const sinrPt = buildLiveSignalPoint(nextModem.mimo?.sinr, nextModem.serving?.sinr, now, label);
          const rsrqPt = buildLiveSignalPoint(nextModem.mimo?.rsrq, nextModem.serving?.rsrq, now, label);
          set((s) => {
            const nextRsrp = appendSignalBucket(s.signalHistory.rsrp, rsrpPt);
            const nextSinr = appendSignalBucket(s.signalHistory.sinr, sinrPt);
            const nextRsrq = appendSignalBucket(s.rsrqHistory, rsrqPt);
            const sigChanged = nextRsrp !== s.signalHistory.rsrp || nextSinr !== s.signalHistory.sinr;
            return {
              lastFrameAt: now,
              stale: false,
              modem: nextModem,
              signalHistory: sigChanged ? { rsrp: nextRsrp, sinr: nextSinr } : s.signalHistory,
              rsrqHistory: nextRsrq,
            };
          });
          return;
        }

        if (ch === "antenna_align" && msg.align) {
          set({ lastFrameAt: now, stale: false, antennaAlign: msg.align as AntennaAlignState });
          return;
        }

        if (ch === "network-monitor" && Array.isArray(msg.interfaces)) {
          const ifaces = msg.interfaces as TrafficInterfaceStats[];
          const usageSum = msg.usageSummary as DataUsageSummary | undefined;
          set((s) => {
            const nextTraffic = buildTrafficState(ifaces, s.traffic.history, s.traffic);
            const history = [
              ...s.traffic.history,
              { ts: now, rxBps: nextTraffic.rxBps, txBps: nextTraffic.txBps },
            ].slice(-120);
            return {
              lastFrameAt: now,
              stale: false,
              traffic: { ...nextTraffic, history },
              ...(usageSum ? { usageSummary: replaceEqualDeep(s.usageSummary, usageSum) } : {}),
            };
          });
          return;
        }

        if (ch === "ping") {
          const point = normalizePing(msg as unknown as Partial<PingPoint>, now);
          set((s) => ({
            lastFrameAt: now,
            stale: false,
            ping: point,
            pingHistory: [...s.pingHistory, point].slice(-180),
          }));
          return;
        }

        if (ch === "memory") {
          const total = Number(msg.total ?? 0);
          const used = Number(msg.used ?? 0);
          const available = Number(msg.available ?? Math.max(0, total - used));
          const computed = total > 0 ? Math.round((used / total) * 1000) / 10 : 0;
          const percent = msg.percent != null ? Number(msg.percent) : computed;
          set({
            lastFrameAt: now,
            stale: false,
            memory: {
              total,
              used,
              available,
              percent: Number.isFinite(percent) ? percent : 0,
              timestamp: String(msg.timestamp ?? new Date(now).toISOString()),
            },
          });
          return;
        }

        if (ch === "uptime") {
          const norm = normalizeUptime(msg as unknown as UptimeTelemetry);
          if (norm) set({ lastFrameAt: now, stale: false, sessionUptime: norm });
          else if (get().stale) set({ lastFrameAt: now, stale: false });
          return;
        }

        if (ch === "device-uptime" || ch === "device_uptime") {
          const norm = normalizeUptime(msg as unknown as UptimeTelemetry);
          if (norm) set({ lastFrameAt: now, stale: false, deviceUptime: norm });
          else if (get().stale) set({ lastFrameAt: now, stale: false });
          return;
        }

        if (ch === "speedtest") {
          const live = msg as unknown as SpeedtestLiveState;
          set({ lastFrameAt: now, stale: false, speedtest: live });
          if (!live.running && live.phase === "complete") {
            void get().refreshSpeedtestHistory();
          }
          return;
        }

        if (ch === "event" && msg.event) {
          if (get().stale || get().lastFrameAt == null || now - (get().lastFrameAt ?? 0) > 1_000) {
            set({ lastFrameAt: now, stale: false });
          }
          const ev = msg.event as ObsEvent;
          useObsStore.getState().pushEvent(ev);
          if (ev?.type === "safe_mode") useGatewayStore.getState().markSafeModeStarted();
          return;
        }

        if (ch === "radio_revert") {
          // The radio change on trial (or its end). Also sent in the initial burst while one is
          // pending, so the keep-or-revert bar comes back after a reconnect or a daemon restart.
          useRevertStore.getState().ingest(msg, now);
          return;
        }

        if (ch === "failover" && msg.failover) {
          if (get().stale || get().lastFrameAt == null || now - (get().lastFrameAt ?? 0) > 1_000) {
            set({ lastFrameAt: now, stale: false });
          }
          useObsStore.getState().setFailover(msg.failover as FailoverStatus);
          return;
        }

        if (ch === "cell-lock-alert" || ch === "alert" || ch === "quecwatch") {
          set((s) => ({
            lastFrameAt: now,
            stale: false,
            alerts: [
              {
                type: ch,
                message: String(msg.message ?? JSON.stringify(msg)),
                timestamp: String(msg.timestamp ?? new Date(now).toISOString()),
              },
              ...s.alerts,
            ].slice(0, 20),
          }));
          return;
        }

        // Any unrecognized frame still proves the gateway is alive.
        if (get().stale || get().lastFrameAt == null || now - (get().lastFrameAt ?? 0) > 1_000) {
          set({ lastFrameAt: now, stale: false });
        }
      };

      ws.onerror = () => {
        if (socket !== ws) return;
        set({ status: "error" });
      };

      ws.onclose = (ev) => {
        if (socket !== ws) return;
        socket = null;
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
          void apiFetch<AuthStateResponse>("/api/v1/auth/status", { skipAuthRedirect: true })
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
            .catch(() => {
              // Network/gateway unreachable (not a 401): keep backing off and retrying.
              scheduleReconnect();
            });
        } else {
          scheduleReconnect();
        }
      };
    } catch {
      set({ status: "error" });
    }
  },

  disconnect: () => {
    everOpened = false;
    consecutiveFailures = 0;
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
 * speculative call a failure (a 401 is an ordinary "not signed in") must not redirect or mark
 * the store as hydrated; a real call always ends hydrated so the console never waits forever.
 */
const hydrateGate = createHydrateGate(async (speculative) => {
  const set = useWsStore.setState;
  try {
    const boot = await apiFetch<BootstrapPayload>("/api/v1/bootstrap", speculative ? { skipAuthRedirect: true } : undefined);
    lastHydrateAt = Date.now();
    set((state) => {
      const pings = Array.isArray(boot.pingHistory)
        ? boot.pingHistory.map((p) => normalizePing(p)).slice(-180)
        : state.pingHistory;
      const ifaces = Array.isArray(boot.traffic?.interfaces) ? boot.traffic.interfaces : [];
      const hist = Array.isArray(boot.traffic?.history) ? boot.traffic.history : state.traffic.history;
      return {
        hydrated: true,
        version: boot.version || state.version,
        modem: boot.modem ? mergeModemFrame(state.modem, boot.modem) : state.modem,
        signalHistory: boot.signalHistory ?? state.signalHistory,
        rsrqHistory: boot.rsrqHistory ?? state.rsrqHistory,
        traffic: buildTrafficState(
          ifaces,
          hist,
          state.traffic,
          boot.traffic?.primaryIface,
          boot.traffic?.lanIface
        ),
        dataUsage: boot.dataUsage ?? state.dataUsage,
        usageSummary: boot.dataUsage?.usageSummary ?? state.usageSummary,
        pingHistory: pings,
        ping: pings[pings.length - 1] ?? state.ping,
        memory: boot.memory ?? state.memory,
        deviceUptime: normalizeUptime(boot.deviceUptime) ?? state.deviceUptime,
        sessionUptime: normalizeUptime(boot.sessionUptime) ?? state.sessionUptime,
        internals: boot.internals ?? state.internals,
        settings: boot.settings ?? state.settings,
        speedtest: boot.speedtest ?? state.speedtest,
        speedtestHistory: Array.isArray(boot.speedtestHistory)
          ? boot.speedtestHistory
          : state.speedtestHistory,
        antennaAlign: boot.antennaAlign ?? state.antennaAlign,
        alerts: Array.isArray(boot.alerts) ? boot.alerts : state.alerts,
      };
    });
    // Gateway-wide state the bootstrap carries: the first-run marker, safe mode, a change on trial.
    useGatewayStore.getState().ingest(boot);
    if (boot && "pendingRevert" in boot) useRevertStore.getState().ingest({ pendingRevert: boot.pendingRevert });
    return true;
  } catch {
    if (!speculative) set({ hydrated: true });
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
function pauseSocket(get: () => WsStoreState, set: (p: Partial<WsStoreState>) => void) {
  clearHiddenPause();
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

function backgroundWork(s: WsStoreState) {
  return {
    speedtestRunning: Boolean(s.speedtest?.running),
    alignActive: telemetryHolds > 0,
    gatewayActionPending: false,
  };
}

function handleWake(get: () => WsStoreState, set: (p: Partial<WsStoreState>) => void) {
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
  if (action === "none") return;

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

function attachWakeListeners(get: () => WsStoreState, set: (p: Partial<WsStoreState>) => void) {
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

function startWatchdog(get: () => WsStoreState, set: (p: Partial<WsStoreState>) => void) {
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
