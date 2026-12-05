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
  | "modem-silent"
  | "checking"
  | "console-stale"
  | "console-connecting"
  | "console-down";

/**
 * "up": some bearer is connected or holds an address. "down": bearers are listed and none is.
 * "unknown": no bearer list at all (a timed-out modem query produces an empty list), which is
 * not evidence of anything.
 */
export type SessionState = "up" | "down" | "unknown";

export interface BearerLike {
  status?: string | null;
  ipv4?: string | null;
  ipv6?: string | null;
}

/** The data session can sit on any context, not only the first one in the list. */
export function sessionState(bearers: readonly BearerLike[] | null | undefined): SessionState {
  if (!bearers || bearers.length === 0) return "unknown";
  return bearers.some((b) => (b.status ?? "").toUpperCase() === "CONNECTED" || Boolean(b.ipv4) || Boolean(b.ipv6)) ? "up" : "down";
}

export type VerdictTone = "good" | "warn" | "bad" | "muted";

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
  /**
   * false: the modem gave no reply at all to the last poll (every command timed out), so the
   * radio fields say nothing about the network. null/true: it answered, or nothing is known yet.
   */
  modemAnswering?: boolean | null;
  hasServing: boolean;
  rat: string | null;
  operator: string | null;
  band: string | null;
  /** What the modem reports about its data bearers, over all of them (see `sessionState`). */
  session: SessionState;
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

export function linkVerdict(input: LinkVerdictInput): LinkVerdict {
  const tier = overallTier(input.rsrp, input.sinr);
  const probe = summarizeProbes(input.probes, input.now);
  const rat = ratLabel(input.rat);
  const operator = input.operator?.trim() || null;
  const attached = input.session === "up";
  // Replies to recent probes prove the link carries traffic, whatever the bearer list says.
  const probesOk = probe.count > 0 && probe.failStreak === 0;
  const probesDown = probe.failStreak >= PROBE_DOWN_STREAK;
  const consoleLive = input.wsStatus === "connected" && !input.stale;

  const signal: LinkVerdict["signal"] =
    tier == null || input.rsrp == null
      ? { value: "No reading", sub: "Signal", tone: "muted", tier: null }
      : {
          value: TIER_LABEL[tier],
          sub: `${input.rsrp} dBm${input.sinr != null ? ` · SINR ${input.sinr} dB` : ""}`,
          tone: tier === "weak" ? "bad" : tier === "fair" ? "warn" : "good",
          tier,
        };

  const session: LinkVerdict["session"] = !input.hasServing
    ? { value: "Not registered", sub: "Data session", tone: "muted" }
    : attached
      ? { value: "Connected", sub: "Data session", tone: "good" }
      : input.session === "unknown"
        ? { value: "Not reported", sub: "Data session", tone: "muted" }
        : probesOk
          ? { value: "Unconfirmed", sub: "Data session", tone: "muted" }
          : { value: "No session", sub: "Data session", tone: "bad" };

  const internet: LinkVerdict["internet"] =
    probe.count === 0
      ? { value: "Not measured", sub: input.probeHost ? `Probe to ${input.probeHost}` : "Internet probe", tone: "muted" }
      : probesDown
        ? { value: "No reply", sub: `${probe.lossPct}% loss${input.probeHost ? ` · ${input.probeHost}` : ""}`, tone: "bad" }
        : probe.latencyMs == null
          ? // Only one or two samples so far and none answered: too little to call the link down.
            { value: "No reply yet", sub: `${probe.count} probe${probe.count === 1 ? "" : "s"}${input.probeHost ? ` · ${input.probeHost}` : ""}`, tone: "warn" }
          : {
              value: `${probe.latencyMs} ms`,
              sub: `${probe.lossPct}% loss${input.probeHost ? ` · ${input.probeHost}` : ""}`,
              tone: (probe.lossPct ?? 0) >= LOSS_DEGRADED_PCT || probe.latencyMs >= LATENCY_DEGRADED_MS ? "warn" : "good",
            };

  const path: LinkVerdict["path"] = !input.hasServing
    ? { value: "No cell", sub: "Path", tone: "muted" }
    : {
        value: [rat, input.band].filter(Boolean).join(" · "),
        sub:
          input.failoverActive == null
            ? (operator ?? "Cellular")
            : `${operator ?? "Cellular"} · ${input.failoverActive ? "carrying failover traffic" : "standby"}`,
        tone: input.failoverActive ? "warn" : "good",
      };

  const base = { internet, signal, session, path, lossPct: probe.lossPct, latencyMs: probe.latencyMs };
  const on = operator ? ` on ${operator}` : "";

  if (!consoleLive) {
    if (input.wsStatus === "connected") {
      return {
        ...base,
        state: "console-stale",
        tone: "warn",
        live: false,
        headline: "Gateway not responding",
        detail: "The console is connected but no telemetry has arrived for several seconds. The readings below are the last known values.",
      };
    }
    if (input.wsStatus === "connecting") {
      return {
        ...base,
        state: "console-connecting",
        tone: "warn",
        live: false,
        headline: input.everConnected ? "Reconnecting…" : "Connecting…",
        detail: "Opening the live telemetry connection to the gateway.",
      };
    }
    return {
      ...base,
      state: "console-down",
      tone: "bad",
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

  if (input.modemAnswering === false) {
    return {
      ...base,
      signal: { value: "No reading", sub: "Signal", tone: "muted", tier: null },
      session: { value: "Unknown", sub: "Data session", tone: "muted" },
      path: { value: "Unknown", sub: "Path", tone: "muted" },
      state: "modem-silent",
      tone: "bad",
      live: true,
      headline: "Modem not answering",
      detail: "The modem stopped answering the gateway's commands, so whether it has a network is unknown. CellCore keeps retrying; if this lasts, restart the gateway from the account menu.",
    };
  }

  if (input.cfun != null && input.cfun !== 1) {
    return {
      ...base,
      state: "radio-off",
      tone: "bad",
      live: true,
      headline: "Radio is off",
      detail: `The modem's radio is switched off (functionality level ${input.cfun}). Turn it back on under Cellular to reconnect.`,
    };
  }

  if (!input.hasServing) {
    return {
      ...base,
      state: "no-service",
      tone: "bad",
      live: true,
      headline: "No cellular service",
      detail: "The modem is searching for a network. Check the SIM, the antennas and any band or cell lock.",
    };
  }

  const tierWords = tier ? `${TIER_LABEL[tier]} ${rat} signal${on}` : `${rat}${on}`;

  if (probesDown) {
    const to = input.probeHost ? ` to ${input.probeHost}` : "";
    return {
      ...base,
      state: "offline",
      tone: "bad",
      live: true,
      headline: "No internet",
      detail: attached
        ? `The data session is up but the last ${probe.failStreak} probes${to} got no reply.`
        : `The last ${probe.failStreak} probes${to} got no reply${input.session === "down" ? " and the modem reports no data session" : ""}.`,
    };
  }

  // Without a reported session the link is only called down when nothing contradicts it: probes
  // that are being answered right now outrank the bearer list.
  if (!attached && !probesOk) {
    if (input.session === "down") {
      return {
        ...base,
        state: "offline",
        tone: "bad",
        live: true,
        headline: "No internet",
        detail: `Registered${on} but there is no data session. Check the APN profile and that the SIM plan is active.`,
      };
    }
    return {
      ...base,
      state: "degraded",
      tone: "warn",
      live: true,
      headline: "Connection not confirmed",
      detail: `Registered${on}, but the modem did not report its data session${probe.count === 0 ? " and no internet probe has answered yet" : " and the latest probe got no reply"}.`,
    };
  }

  if (probe.count > 0 && probe.failStreak === probe.count) {
    // Fewer than PROBE_DOWN_STREAK samples, all lost: not enough to call the link down.
    return {
      ...base,
      state: "degraded",
      tone: "warn",
      live: true,
      headline: "Unstable connection",
      detail: `The last ${probe.count === 1 ? "probe" : `${probe.count} probes`}${input.probeHost ? ` to ${input.probeHost}` : ""} got no reply; waiting for more before calling the link down. ${tierWords}.`,
    };
  }

  if (probe.lossPct != null && probe.lossPct >= LOSS_DEGRADED_PCT) {
    return {
      ...base,
      state: "degraded",
      tone: "warn",
      live: true,
      headline: "Unstable connection",
      detail: `${probe.lossPct}% of recent probes were lost. ${tierWords}.`,
    };
  }
  if (probe.latencyMs != null && probe.latencyMs >= LATENCY_DEGRADED_MS) {
    return {
      ...base,
      state: "degraded",
      tone: "warn",
      live: true,
      headline: "Slow connection",
      detail: `Replies take about ${probe.latencyMs} ms. ${tierWords}.`,
    };
  }
  if (tier === "weak") {
    return {
      ...base,
      state: "degraded",
      tone: "warn",
      live: true,
      headline: "Online, weak signal",
      detail: `${tierWords}. Speeds will be low and the link may drop; try Antenna Aim.`,
    };
  }

  return {
    ...base,
    state: "online",
    tone: "good",
    live: true,
    headline: "Online",
    detail:
      probe.count === 0
        ? `${tierWords}. The data session is up; the internet probe has not reported yet.`
        : `${tierWords}${probe.latencyMs != null ? `, ${probe.latencyMs} ms to the internet` : ""}.${
            attached ? "" : " Probes are being answered, although the modem did not report a data session."
          }`,
  };
}
