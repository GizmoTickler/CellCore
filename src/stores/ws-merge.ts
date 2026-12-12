import { pickActiveRmnetInterfaces } from "@/lib/parsers";
import { mergeModemFrame, replaceEqualDeep } from "@/lib/structural-share.ts";
import { useGatewayStore } from "./gateway-store";
import { useObsStore } from "./obs-store";
import { useRevertStore } from "./revert-store";
import type { FailoverStatus, ObsEvent } from "@/types/obs";
import type {
  AntennaAlignState,
  BootstrapPayload,
  DataUsageSummary,
  ModemSnapshot,
  PingPoint,
  SignalHistoryPoint,
  SpeedtestLiveState,
  TrafficInterfaceStats,
  UptimeTelemetry,
  WsStoreState,
} from "@/types/cellcore";

export interface AbFlashProgress {
  running: boolean;
  phase: string;
  currentPartition: string | null;
  completed: number;
  total: number;
  ok: boolean | null;
  error: string | null;
  updatedAt: number;
}

export type WsStoreWithAbFlash = WsStoreState & {
  abFlash: AbFlashProgress | null;
};

export const INITIAL_SPEEDTEST: SpeedtestLiveState = {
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

const SIGNAL_BUCKET_MS = 1_000;
const SIGNAL_HISTORY_CAP = 180;

export type WsSetState = (
  partial: Partial<WsStoreWithAbFlash> | ((s: WsStoreWithAbFlash) => Partial<WsStoreWithAbFlash>)
) => void;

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

export function normalizePing(raw: Partial<PingPoint>, fallbackTs = Date.now()): PingPoint {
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

export function normalizeUptime(raw: UptimeTelemetry | null | undefined): UptimeTelemetry | null {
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

export function buildTrafficState(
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

export function applyBootstrapPayload(state: WsStoreState, boot: BootstrapPayload): Partial<WsStoreState> {
  const pings = Array.isArray(boot.pingHistory)
    ? boot.pingHistory.map((p) => normalizePing(p)).slice(-180)
    : state.pingHistory;
  const ifaces = Array.isArray(boot.traffic?.interfaces) ? boot.traffic.interfaces : [];
  const hist = Array.isArray(boot.traffic?.history) ? boot.traffic.history : state.traffic.history;
  const now = Date.now();
  const label = new Date(now).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const mergedModem = boot.modem ? mergeModemFrame(state.modem, boot.modem) : state.modem;
  const rawSig = boot.signalHistory ?? state.signalHistory;
  const rawRsrq = boot.rsrqHistory ?? state.rsrqHistory;
  const seededRsrp =
    rawSig.rsrp.length > 0
      ? rawSig.rsrp
      : appendSignalBucket([], buildLiveSignalPoint(mergedModem?.mimo?.rsrp, mergedModem?.serving?.rsrp, now, label));
  const seededSinr =
    rawSig.sinr.length > 0
      ? rawSig.sinr
      : appendSignalBucket([], buildLiveSignalPoint(mergedModem?.mimo?.sinr, mergedModem?.serving?.sinr, now, label));
  const seededRsrq =
    rawRsrq.length > 0
      ? rawRsrq
      : appendSignalBucket([], buildLiveSignalPoint(mergedModem?.mimo?.rsrq, mergedModem?.serving?.rsrq, now, label));
  return {
    hydrated: true,
    version: boot.version || state.version,
    modem: mergedModem,
    signalHistory: { rsrp: seededRsrp, sinr: seededSinr },
    rsrqHistory: seededRsrq,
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
}

export function applyWsFrame(
  msg: Record<string, unknown>,
  now: number,
  get: () => WsStoreWithAbFlash,
  set: WsSetState
): void {
  const ch = String(msg?.channel ?? msg?.type ?? "");

  if (ch === "rf_snapshot" && msg.modem) {
    // A frame may omit identity/thermals/bearers/timeAdvance when unchanged; merge it onto the
    // previous snapshot and share unchanged sub-trees so untouched selectors do not re-render.
    const nextModem = mergeModemFrame(get().modem, msg.modem as Partial<ModemSnapshot>);
    const label = new Date(now).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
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

  if (ch === "ab_flash") {
    const src = (msg.job && typeof msg.job === "object" ? (msg.job as Record<string, unknown>) : msg);
    const cur = src.currentPartition;
    const err = src.error;
    set({
      lastFrameAt: now,
      stale: false,
      abFlash: {
        running: Boolean(src.running),
        phase: typeof src.phase === "string" ? src.phase : "",
        currentPartition: typeof cur === "string" && cur ? cur : null,
        completed: Number(src.completed ?? 0) || 0,
        total: Number(src.total ?? 0) || 0,
        ok: typeof src.ok === "boolean" ? src.ok : null,
        error: typeof err === "string" && err ? err : null,
        updatedAt: now,
      },
    });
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
}
