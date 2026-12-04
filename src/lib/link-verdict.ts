/**
 * "Is the internet working, on which path, how good?" as one pure function.
 *
 * The Status headline, the sidebar capsule, the header pill and the hero glow all read this
 * verdict, so they cannot disagree. Connectivity comes first (console reachability, radio state,
 * data session, probe results); signal quality only qualifies an otherwise working link.
 *
 * Pure module: no DOM, no React, no store access (unit-tested with `node --test`).
 */
import { TIER_LABEL, overallTier, type SignalTier } from "./signal.ts";

export type LinkState =
  | "online"
  | "degraded"
  | "offline"
  | "no-service"
  | "radio-off"
  | "checking"
  | "console-stale"
  | "console-connecting"
  | "console-down";

export type VerdictTone = "jade" | "saffron" | "crimson" | "muted";

export interface ProbeSample {
  ok: boolean;
  latency: number;
  ts: number;
}

export interface LinkVerdictInput {
  /** WebSocket state of the console itself. */
  wsStatus: "connecting" | "connected" | "disconnected" | "error";
  stale: boolean;
  everConnected: boolean;
  /** True once the first bootstrap or telemetry frame arrived. */
  hydrated: boolean;
  hasServing: boolean;
  rat: string | null;
  operator: string | null;
  band: string | null;
  bearerStatus: string | null;
  bearerHasAddress: boolean;
  cfun: number | null;
  rsrp: number | null;
  sinr: number | null;
  /** Probe history, oldest first. */
  probes: readonly ProbeSample[];
  probeHost: string | null;
  now: number;
  /** null = unknown (failover state not loaded). */
  failoverActive: boolean | null;
}

export interface LinkVerdict {
  state: LinkState;
  tone: VerdictTone;
  /** Two or three words for the H1. */
  headline: string;
  /** One plain sentence explaining the headline. */
  detail: string;
  /** Whether the readings behind the verdict are current. */
  live: boolean;
  internet: { value: string; sub: string; tone: VerdictTone };
  signal: { value: string; sub: string; tone: VerdictTone; tier: SignalTier | null };
  session: { value: string; sub: string; tone: VerdictTone };
  path: { value: string; sub: string; tone: VerdictTone };
  /** Packet loss over the recent probe window, 0-100, or null when nothing was measured. */
  lossPct: number | null;
  /** Median latency of successful recent probes in ms, or null. */
  latencyMs: number | null;
}

/** Probes older than this say nothing about the link right now. */
export const PROBE_WINDOW_MS = 5 * 60_000;
export const PROBE_WINDOW_SAMPLES = 10;
/** Consecutive failed probes (newest first) that mean "no internet". */
export const PROBE_DOWN_STREAK = 3;
export const LOSS_DEGRADED_PCT = 20;
export const LATENCY_DEGRADED_MS = 300;

export function ratLabel(rat: string | null | undefined): string {
  const r = (rat ?? "").toUpperCase();
  if (!r || r === "UNKNOWN") return "Cellular";
  if (r.includes("NR") && r.includes("NSA")) return "5G NSA";
  if (r.includes("NR") || r.includes("5G")) return r.includes("SA") ? "5G SA" : "5G";
  if (r.includes("LTE") || r.includes("EUTRA")) return "LTE";
  if (r.includes("WCDMA") || r.includes("UMTS")) return "3G";
  return rat ?? "Cellular";
}

export interface ProbeSummary {
  count: number;
  lossPct: number | null;
  latencyMs: number | null;
  failStreak: number;
}

export function summarizeProbes(probes: readonly ProbeSample[], now: number): ProbeSummary {
  const recent = probes.filter((p) => now - p.ts <= PROBE_WINDOW_MS && now - p.ts >= -5_000).slice(-PROBE_WINDOW_SAMPLES);
  if (recent.length === 0) return { count: 0, lossPct: null, latencyMs: null, failStreak: 0 };
  const fails = recent.filter((p) => !p.ok).length;
  let failStreak = 0;
  for (let i = recent.length - 1; i >= 0 && !recent[i].ok; i--) failStreak++;
  const good = recent
    .filter((p) => p.ok && Number.isFinite(p.latency) && p.latency > 0)
    .map((p) => p.latency)
    .sort((a, b) => a - b);
  const latencyMs = good.length ? good[Math.floor((good.length - 1) / 2)] : null;
  return {
    count: recent.length,
    lossPct: Math.round((fails / recent.length) * 100),
    latencyMs: latencyMs == null ? null : Math.round(latencyMs),
    failStreak,
  };
}

function isAttachedBearer(status: string | null, hasAddress: boolean): boolean {
  return (status ?? "").toUpperCase() === "CONNECTED" || hasAddress;
}

export function linkVerdict(input: LinkVerdictInput): LinkVerdict {
  const tier = overallTier(input.rsrp, input.sinr);
  const probe = summarizeProbes(input.probes, input.now);
  const rat = ratLabel(input.rat);
  const operator = input.operator?.trim() || null;
  const attached = isAttachedBearer(input.bearerStatus, input.bearerHasAddress);
  const consoleLive = input.wsStatus === "connected" && !input.stale;

  const signal: LinkVerdict["signal"] =
    tier == null || input.rsrp == null
      ? { value: "No reading", sub: "Signal", tone: "muted", tier: null }
      : {
          value: TIER_LABEL[tier],
          sub: `${input.rsrp} dBm${input.sinr != null ? ` · SINR ${input.sinr} dB` : ""}`,
          tone: tier === "weak" ? "crimson" : tier === "fair" ? "saffron" : "jade",
          tier,
        };

  const session: LinkVerdict["session"] = !input.hasServing
    ? { value: "Not registered", sub: "Data session", tone: "muted" }
    : attached
      ? { value: "Connected", sub: "Data session", tone: "jade" }
      : { value: "No session", sub: "Data session", tone: "crimson" };

  const internet: LinkVerdict["internet"] =
    probe.count === 0
      ? { value: "Not measured", sub: input.probeHost ? `Probe to ${input.probeHost}` : "Internet probe", tone: "muted" }
      : probe.failStreak >= Math.min(PROBE_DOWN_STREAK, probe.count)
        ? { value: "No reply", sub: `${probe.lossPct}% loss${input.probeHost ? ` · ${input.probeHost}` : ""}`, tone: "crimson" }
        : {
            value: probe.latencyMs != null ? `${probe.latencyMs} ms` : "No reply",
            sub: `${probe.lossPct}% loss${input.probeHost ? ` · ${input.probeHost}` : ""}`,
            tone: (probe.lossPct ?? 0) >= LOSS_DEGRADED_PCT || (probe.latencyMs ?? 0) >= LATENCY_DEGRADED_MS ? "saffron" : "jade",
          };

  const path: LinkVerdict["path"] = !input.hasServing
    ? { value: "No cell", sub: "Path", tone: "muted" }
    : {
        value: [rat, input.band].filter(Boolean).join(" · "),
        sub:
          input.failoverActive == null
            ? (operator ?? "Cellular")
            : `${operator ?? "Cellular"} · ${input.failoverActive ? "carrying failover traffic" : "standby"}`,
        tone: input.failoverActive ? "saffron" : "jade",
      };

  const base = { internet, signal, session, path, lossPct: probe.lossPct, latencyMs: probe.latencyMs };
  const on = operator ? ` on ${operator}` : "";

  if (!consoleLive) {
    if (input.wsStatus === "connected") {
      return {
        ...base,
        state: "console-stale",
        tone: "saffron",
        live: false,
        headline: "Gateway not responding",
        detail: "The console is connected but no telemetry has arrived for several seconds. The readings below are the last known values.",
      };
    }
    if (input.wsStatus === "connecting") {
      return {
        ...base,
        state: "console-connecting",
        tone: "saffron",
        live: false,
        headline: input.everConnected ? "Reconnecting…" : "Connecting…",
        detail: "Opening the live telemetry connection to the gateway.",
      };
    }
    return {
      ...base,
      state: "console-down",
      tone: "crimson",
      live: false,
      headline: "Can't reach the gateway",
      detail: "This browser lost its connection to the gateway. That says nothing about the cellular link itself; the readings below are the last known values.",
    };
  }

  if (!input.hydrated) {
    return {
      ...base,
      state: "checking",
      tone: "muted",
      live: true,
      headline: "Checking the link…",
      detail: "Waiting for the first radio report from the modem.",
    };
  }

  if (input.cfun != null && input.cfun !== 1) {
    return {
      ...base,
      state: "radio-off",
      tone: "crimson",
      live: true,
      headline: "Radio is off",
      detail: `The modem's radio is switched off (functionality level ${input.cfun}). Turn it back on under Cellular to reconnect.`,
    };
  }

  if (!input.hasServing) {
    return {
      ...base,
      state: "no-service",
      tone: "crimson",
      live: true,
      headline: "No cellular service",
      detail: "The modem is searching for a network. Check the SIM, the antennas and any band or cell lock.",
    };
  }

  if (!attached) {
    return {
      ...base,
      state: "offline",
      tone: "crimson",
      live: true,
      headline: "No internet",
      detail: `Registered${on} but there is no data session. Check the APN profile and that the SIM plan is active.`,
    };
  }

  if (probe.count > 0 && probe.failStreak >= Math.min(PROBE_DOWN_STREAK, probe.count)) {
    return {
      ...base,
      state: "offline",
      tone: "crimson",
      live: true,
      headline: "No internet",
      detail: `The data session is up but the last ${probe.failStreak} probe${probe.failStreak === 1 ? "" : "s"}${input.probeHost ? ` to ${input.probeHost}` : ""} got no reply.`,
    };
  }

  const tierWords = tier ? `${TIER_LABEL[tier]} ${rat} signal${on}` : `${rat}${on}`;

  if (probe.lossPct != null && probe.lossPct >= LOSS_DEGRADED_PCT) {
    return {
      ...base,
      state: "degraded",
      tone: "saffron",
      live: true,
      headline: "Unstable connection",
      detail: `${probe.lossPct}% of recent probes were lost. ${tierWords}.`,
    };
  }
  if (probe.latencyMs != null && probe.latencyMs >= LATENCY_DEGRADED_MS) {
    return {
      ...base,
      state: "degraded",
      tone: "saffron",
      live: true,
      headline: "Slow connection",
      detail: `Replies take about ${probe.latencyMs} ms. ${tierWords}.`,
    };
  }
  if (tier === "weak") {
    return {
      ...base,
      state: "degraded",
      tone: "saffron",
      live: true,
      headline: "Online, weak signal",
      detail: `${tierWords}. Speeds will be low and the link may drop; try Antenna Aim.`,
    };
  }

  return {
    ...base,
    state: "online",
    tone: "jade",
    live: true,
    headline: "Online",
    detail:
      probe.count === 0
        ? `${tierWords}. The data session is up; the internet probe has not reported yet.`
        : `${tierWords}${probe.latencyMs != null ? `, ${probe.latencyMs} ms to the internet` : ""}.`,
  };
}
