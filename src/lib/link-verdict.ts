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
import type {
  AssuranceIncident,
  AssurancePath,
  AssuranceResponse,
  AssuranceRouterResponse,
  AssuranceVerdict,
} from "../types/obs.ts";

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
  /** Optional v7 server assurance snapshot (/api/v1/assurance). */
  assurance?: AssuranceResponse | null;
  /** Browser timestamp (ms) when `assurance` was received; enables client-side expiry. */
  assuranceReceivedAt?: number | null;
  /** Optional v7 upstream router snapshot (/api/v1/assurance/router). */
  routerAssurance?: AssuranceRouterResponse | null;
  /** Optional v7 incident summaries (/api/v1/assurance/incidents). */
  incidents?: readonly AssuranceIncident[];
  /** True while a keep-or-revert radio trial is active. */
  pendingTrial?: boolean;
}

export interface AssuranceLayerSummary {
  label: string;
  detail: string;
  tone: VerdictTone;
  v4Verdict?: AssuranceVerdict | null;
  v6Verdict?: AssuranceVerdict | null;
  expiresInMs?: number | null;
  owner?: string | null;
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
  /** Whether v7 server assurance backs the verdict or v6 heuristics were used. */
  evidenceMode: "v7_assurance" | "v6_limited";
  /** Short status label for compact dock/header pills. */
  dockLabel: string;
  management: { label: string; detail: string; tone: VerdictTone; live: boolean };
  gateway: AssuranceLayerSummary;
  downstream: AssuranceLayerSummary;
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

interface EffectivePath {
  verdict: AssuranceVerdict;
  expiresInMs: number | null;
  ageMs: number | null;
  reasonCodes: string[];
}

function resolvePath(path: AssurancePath | undefined, elapsedMs: number): EffectivePath | null {
  if (!path) return null;
  const expiresInMs = path.expiresInMs == null ? null : Math.max(0, path.expiresInMs - elapsedMs);
  const ageMs = path.ageMs == null ? null : path.ageMs + elapsedMs;
  const expired = (path.verdict === "verified" || path.verdict === "failed") && expiresInMs === 0;
  return {
    verdict: expired ? "stale" : path.verdict,
    expiresInMs,
    ageMs,
    reasonCodes: expired ? ["expired"] : path.reasonCodes,
  };
}

function minPositiveTtl(paths: Array<EffectivePath | null>): number | null {
  let min: number | null = null;
  for (const p of paths) {
    if (p?.expiresInMs != null) {
      min = min == null ? p.expiresInMs : Math.min(min, p.expiresInMs);
    }
  }
  return min;
}

const ASSURANCE_REFRESH_MIN_MS = 5_000;
const ASSURANCE_REFRESH_MAX_MS = 15_000;

/**
 * Compute the next background poll delay for `/api/v1/assurance` while the console
 * is connected and visible. Refreshes well ahead of failover (13 s) and standby
 * (123 s) TTLs, while clamping to >= 5 s so short-TTL client expiry stays observable
 * and genuinely expired server snapshots never busy-loop.
 */
export function nextAssuranceRefreshMs(assurance: AssuranceResponse | null | undefined): number {
  if (!assurance || assurance.paths.length === 0) return ASSURANCE_REFRESH_MAX_MS;
  let soonestMs: number | null = null;
  for (const p of assurance.paths) {
    if (p.expiresInMs != null && p.expiresInMs > 0) {
      soonestMs = soonestMs == null ? p.expiresInMs : Math.min(soonestMs, p.expiresInMs);
    }
  }
  if (soonestMs == null) return ASSURANCE_REFRESH_MAX_MS;
  return Math.min(ASSURANCE_REFRESH_MAX_MS, Math.max(ASSURANCE_REFRESH_MIN_MS, Math.floor(soonestMs * 0.6)));
}

function summarizeGatewayLayer(
  v4: EffectivePath | null,
  v6: EffectivePath | null,
  coverage: string,
  schemaOk: boolean,
  hasAssurance: boolean
): AssuranceLayerSummary {
  const mk = (label: string, detail: string, tone: VerdictTone, exp: number | null = null): AssuranceLayerSummary => ({
    label,
    detail,
    tone,
    v4Verdict: schemaOk ? (v4?.verdict ?? null) : null,
    v6Verdict: schemaOk ? (v6?.verdict ?? null) : null,
    expiresInMs: exp,
  });
  if (!hasAssurance) return mk("Limited evidence", "Server assurance unavailable; relying on legacy probe heuristics.", "warn");
  if (!schemaOk) return mk("Unsupported schema", "Server assurance schema version is not supported by this console.", "warn");
  if (coverage === "none") return mk("Limited evidence", "Coexist dataplane active; native gateway transport assurance is inactive.", "warn");
  const active = [v4, v6].filter((p): p is EffectivePath => Boolean(p && p.verdict !== "disconnected" && p.verdict !== "unsupported"));
  const exp = minPositiveTtl([v4, v6]);
  if (active.length === 0) return mk("Disconnected", "No connected IPv4 or IPv6 gateway bearer.", "bad", exp);
  if (active.some((p) => p.verdict === "failed")) {
    const allFailed = active.every((p) => p.verdict === "failed");
    return mk(allFailed ? "Failed" : "Partial failure", allFailed ? "Gateway transport probes failed." : "One address family failed gateway transport checks.", allFailed ? "bad" : "warn", exp);
  }
  if (active.every((p) => p.verdict === "stale")) return mk("Evidence expired", "Gateway assurance evidence expired without fresh probe results.", "warn", exp);
  if (active.every((p) => p.verdict === "verified")) {
    const pt = v4?.verdict === "unsupported";
    return mk(pt ? "Verified (IPv6)" : "Verified", pt ? "Gateway IPv6 transport verified; IPv4 is in passthrough mode." : "Gateway IPv4 and IPv6 transport verified.", "good", exp);
  }
  return mk(active.some((p) => p.verdict === "verified") ? "Partial" : "Unverified", "At least one connected gateway family lacks current transport verification.", "warn", exp);
}

function summarizeDownstreamLayer(
  v4: EffectivePath | null,
  v6: EffectivePath | null,
  router: AssuranceRouterResponse | null | undefined,
  schemaOk: boolean,
  hasAssurance: boolean
): AssuranceLayerSummary {
  const owner = router?.shapingOwner ?? null;
  const mk = (label: string, detail: string, tone: VerdictTone, exp: number | null = null): AssuranceLayerSummary => ({
    label,
    detail,
    tone,
    v4Verdict: schemaOk ? (v4?.verdict ?? null) : null,
    v6Verdict: schemaOk ? (v6?.verdict ?? null) : null,
    expiresInMs: exp,
    owner,
  });
  if (!hasAssurance || !schemaOk) return mk("Not reported", "Upstream router observation requires v7 server assurance.", "muted");
  const active = [v4, v6].filter((p): p is EffectivePath => Boolean(p && p.verdict !== "disconnected" && p.verdict !== "unsupported"));
  const exp = minPositiveTtl([v4, v6]);
  if (active.length === 0) return mk("Disconnected", "No active downstream cellular path.", "muted", exp);
  if (active.some((p) => p.verdict === "failed")) return mk("Failed", "Upstream router reported downstream cellular path failure.", "bad", exp);
  if (active.every((p) => p.verdict === "verified")) {
    const pt = v6?.verdict === "unsupported";
    return mk(
      pt ? "Verified (IPv4)" : "Verified",
      pt
        ? "Upstream router confirmed downstream IPv4 cellular traffic; IPv6 is not offered in passthrough."
        : "Upstream router confirmed end-to-end cellular traffic.",
      "good",
      exp
    );
  }
  if (active.some((p) => p.verdict === "stale")) return mk("Stale", "Upstream router observation expired without a refresh.", "warn", exp);
  return mk(
    active.some((p) => p.verdict === "verified") ? "Partial" : "Unverified",
    v4?.verdict === "unverified"
      ? "Downstream IPv4 is unverified without a fresh upstream router report."
      : "Waiting for upstream router downstream observation.",
    "warn",
    exp
  );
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

  const hasAssurance = input.assurance != null;
  const schemaOk = hasAssurance && input.assurance!.schemaVersion === 1 && input.assurance!.paths.length > 0;
  const elapsedMs = input.assuranceReceivedAt != null ? Math.max(0, input.now - input.assuranceReceivedAt) : 0;
  const findPath = (family: "v4" | "v6", vantage: "gateway" | "downstream") =>
    schemaOk ? resolvePath(input.assurance!.paths.find((p) => p.family === family && p.vantage === vantage), elapsedMs) : null;
  const gwV4 = findPath("v4", "gateway");
  const gwV6 = findPath("v6", "gateway");
  const dsV4 = findPath("v4", "downstream");
  const dsV6 = findPath("v6", "downstream");
  const coverage = schemaOk ? input.assurance!.coverage : "none";
  const evidenceMode: LinkVerdict["evidenceMode"] = schemaOk && coverage === "gateway_transport" ? "v7_assurance" : "v6_limited";

  const management: LinkVerdict["management"] = consoleLive
    ? { label: "Live", detail: "Console WebSocket is receiving live gateway telemetry.", tone: "good", live: true }
    : input.wsStatus === "connected"
      ? { label: "Stale", detail: "Console connected, but no telemetry frame arrived recently.", tone: "warn", live: false }
      : input.wsStatus === "connecting"
        ? { label: input.everConnected ? "Reconnecting" : "Connecting", detail: "Opening telemetry connection to the gateway.", tone: "warn", live: false }
        : { label: "Unreachable", detail: "Browser lost its connection to the gateway.", tone: "bad", live: false };

  const gateway = summarizeGatewayLayer(gwV4, gwV6, coverage, schemaOk, hasAssurance);
  const downstream = summarizeDownstreamLayer(dsV4, dsV6, input.routerAssurance, schemaOk, hasAssurance);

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

  const finish = (
    state: LinkState,
    tone: VerdictTone,
    headline: string,
    detail: string,
    live = true
  ): LinkVerdict => {
    const dockLabel = !live
      ? management.label === "Unreachable"
        ? "Offline"
        : management.label
      : state === "offline" || state === "no-service" || state === "radio-off" || state === "modem-silent"
        ? "Offline"
        : state === "degraded"
          ? "Degraded"
          : evidenceMode === "v6_limited" && hasAssurance
            ? "Limited evidence"
            : "Live";
    return { state, tone, headline, detail, live, evidenceMode, dockLabel, management, gateway, downstream, internet, signal, session, path, lossPct: probe.lossPct, latencyMs: probe.latencyMs };
  };

  const on = operator ? ` on ${operator}` : "";

  if (!consoleLive) {
    if (input.wsStatus === "connected") {
      return finish("console-stale", "warn", "Gateway not responding", "The console is connected but no telemetry has arrived for several seconds. The readings below are the last known values.", false);
    }
    if (input.wsStatus === "connecting") {
      return finish("console-connecting", "warn", input.everConnected ? "Reconnecting…" : "Connecting…", "Opening the live telemetry connection to the gateway.", false);
    }
    return finish("console-down", "bad", "Can't reach the gateway", "This browser lost its connection to the gateway. That says nothing about the cellular link itself; the readings below are the last known values.", false);
  }

  if (!input.hydrated) {
    return finish("checking", "muted", "Checking the link…", "Waiting for the first radio report from the modem.");
  }

  if (input.modemAnswering === false) {
    return {
      ...finish("modem-silent", "bad", "Modem not answering", "The modem stopped answering the gateway's commands, so whether it has a network is unknown. CellCore keeps retrying; if this lasts, restart the gateway from the account menu."),
      signal: { value: "No reading", sub: "Signal", tone: "muted", tier: null },
      session: { value: "Unknown", sub: "Data session", tone: "muted" },
      path: { value: "Unknown", sub: "Path", tone: "muted" },
    };
  }

  if (input.cfun != null && input.cfun !== 1) {
    return finish("radio-off", "bad", "Radio is off", `The modem's radio is switched off (functionality level ${input.cfun}). Turn it back on under Cellular to reconnect.`);
  }

  if (!input.hasServing) {
    return finish("no-service", "bad", "No cellular service", "The modem is searching for a network. Check the SIM, the antennas and any band or cell lock.");
  }

  const tierWords = tier ? `${TIER_LABEL[tier]} ${rat} signal${on}` : `${rat}${on}`;

  if (evidenceMode === "v7_assurance") {
    const openIncidents = (input.incidents ?? []).filter((i) => i.state === "open");
    const dnsIncident = openIncidents.find((i) => i.service === "dns" || i.diagnosis?.primaryAtOpen === "dns");
    const trialNote = input.pendingTrial ? " Radio trial active." : "";

    if (gateway.tone === "bad") return finish("offline", "bad", "No internet", `${gateway.detail}${trialNote}`);
    if (downstream.tone === "bad") return finish("offline", "bad", "Downstream path failed", `${downstream.detail} ${gateway.detail}${trialNote}`);
    if (dnsIncident) return finish("degraded", "warn", "DNS degraded", `Gateway transport is up, but DNS checks are failing.${trialNote}`);
    if (openIncidents.length > 0) return finish("degraded", "warn", "Service incident active", `${openIncidents.length} open assurance incident${openIncidents.length === 1 ? "" : "s"} (${openIncidents[0].service}).${trialNote}`);
    if (gateway.label === "Evidence expired") return finish("degraded", "warn", "Assurance expired", `${gateway.detail}${trialNote}`);
    if (gateway.tone === "warn") return finish("degraded", "warn", "Gateway unconfirmed", `${gateway.detail}${trialNote}`);
    if (downstream.tone === "warn") return finish("degraded", "warn", downstream.label === "Stale" ? "Router report stale" : "Client path unverified", `${gateway.detail} ${downstream.detail}${trialNote}`);
  }

  if (probesDown) {
    const to = input.probeHost ? ` to ${input.probeHost}` : "";
    return finish(
      "offline",
      "bad",
      "No internet",
      attached
        ? `The data session is up but the last ${probe.failStreak} probes${to} got no reply.`
        : `The last ${probe.failStreak} probes${to} got no reply${input.session === "down" ? " and the modem reports no data session" : ""}.`
    );
  }

  if (!attached && !probesOk) {
    if (input.session === "down") {
      return finish("offline", "bad", "No internet", `Registered${on} but there is no data session. Check the APN profile and that the SIM plan is active.`);
    }
    return finish("degraded", "warn", "Connection not confirmed", `Registered${on}, but the modem did not report its data session${probe.count === 0 ? " and no internet probe has answered yet" : " and the latest probe got no reply"}.`);
  }

  if (probe.count > 0 && probe.failStreak === probe.count) {
    return finish("degraded", "warn", "Unstable connection", `The last ${probe.count === 1 ? "probe" : `${probe.count} probes`}${input.probeHost ? ` to ${input.probeHost}` : ""} got no reply; waiting for more before calling the link down. ${tierWords}.`);
  }

  if (probe.lossPct != null && probe.lossPct >= LOSS_DEGRADED_PCT) {
    return finish("degraded", "warn", "Unstable connection", `${probe.lossPct}% of recent probes were lost. ${tierWords}.`);
  }
  if (probe.latencyMs != null && probe.latencyMs >= LATENCY_DEGRADED_MS) {
    return finish("degraded", "warn", "Slow connection", `Replies take about ${probe.latencyMs} ms. ${tierWords}.`);
  }
  if (tier === "weak") {
    return finish("degraded", "warn", "Online, weak signal", `${tierWords}. Speeds will be low and the link may drop; try Antenna Aim.`);
  }

  const limitedNote = hasAssurance && evidenceMode === "v6_limited" ? " (Limited evidence: v6 fallback)." : "";
  return finish(
    "online",
    "good",
    "Online",
    probe.count === 0
      ? `${tierWords}. The data session is up; the internet probe has not reported yet.${limitedNote}`
      : `${tierWords}${probe.latencyMs != null ? `, ${probe.latencyMs} ms to the internet` : ""}.${
          attached ? "" : " Probes are being answered, although the modem did not report a data session."
        }${limitedNote}`
  );
}
