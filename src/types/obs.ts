/** Types for the observability endpoints (events, failover, usage cycle, notifications). */

export type EventSeverity = "info" | "warning" | "critical";

export type EventType =
  | "handover"
  | "band_change"
  | "rat_change"
  | "ca_change"
  | "registration_lost"
  | "registration_regained"
  | "bearer_change"
  | "public_ip_change"
  | "quecwatch_recovery"
  | "r10_action"
  | "scheduled_reboot"
  | "daemon_start"
  | "ota_install"
  | "failover_start"
  | "failover_end"
  | "work_deferred"
  | "forced_action"
  | "usage_threshold"
  | "standby_leak"
  | "sms_received"
  | "vpn"
  | "antenna_degraded"
  | "thermal_throttle"
  | "sar_backoff"
  | "air_cipher_null"
  | "modem_ssr"
  | "cell_lock_bypassed"
  | "login_throttled"
  | "radio_reverted"
  | "safe_mode"
  | "certificate";

export interface ObsEvent {
  id: number;
  /** Unix seconds. */
  ts: number;
  type: EventType;
  severity: EventSeverity;
  title: string;
  detail: Record<string, unknown> | null;
}

export interface EventsResponse {
  events: ObsEvent[];
  stored: number;
  countsSinceStart: Record<string, number>;
  types: EventType[];
}

export interface FailoverEpisode {
  startedAt: number;
  bytes: number;
  source: "hint" | "throughput";
}

export interface FailoverSummary {
  startedAt: number;
  endedAt: number;
  durationSecs: number;
  bytes: number;
  source: "hint" | "throughput";
}

export interface FailoverConfig {
  throughputDetect: boolean;
  baselineBps: number;
  sustainSecs: number;
  releaseSecs: number;
  hintTtlSecs: number;
  /** Packets per second that also count as traffic; 0 turns the packet signal off. */
  activityPps: number;
  /** Least bit rate for the packet signal to count. */
  activityMinBps: number;
}

export interface FailoverStatus {
  active: boolean;
  source: "hint" | "throughput" | null;
  since: number;
  avgBps: number;
  avgPps: number;
  baselineBps: number;
  activityPps: number;
  throughputActive: boolean;
  hint: { role: "active" | "standby"; ageSecs: number; fresh: boolean } | null;
  episode: FailoverEpisode | null;
  lastEpisode: FailoverSummary | null;
  episodesTotal: number;
  /** When a scheduled reboot was put off because of a failover; it follows once that is over. */
  deferredRebootAt?: number | null;
  config: FailoverConfig;
}

export interface UsageCycle {
  cycleDay: number;
  cycleStart: string;
  cycleEnd: string;
  nextCycleStart: string;
  cycleDays: number;
  daysElapsed: number;
  daysRemaining: number;
  rxBytes: number;
  txBytes: number;
  totalBytes: number;
  projectedBytes: number;
  quotaBytes: number | null;
  usedPct: number | null;
  projectedPct: number | null;
  thresholds: number[];
  thresholdsFired: number[];
  today: { date: string; rxBytes: number; txBytes: number };
  daily: Array<{ date: string; rxBytes: number; txBytes: number }>;
  previousCycle: { start: string; end: string; rxBytes: number; txBytes: number; totalBytes: number } | null;
  lifetime: { rxBytes: number; txBytes: number };
  standby: { todayBytes: number; floorBytes: number; alertedToday: boolean };
  alerts: { thresholdsEnabled: boolean; standbyFloorBytes: number };
}

export interface NotifyConfigView {
  enabled: boolean;
  kinds: Record<string, boolean>;
  dedupeSecs: number;
  ratePerHour: number;
  quiet: { enabled: boolean; start: string; end: string; allowCritical: boolean };
  email: {
    enabled: boolean;
    recipient?: string;
    smtpHost?: string;
    smtpPort?: number;
    smtpSender?: string;
    /** Empty when it is the sender's address. */
    smtpUser?: string;
    smtpConfigured?: boolean; programInstalled?: boolean;
  };
  webhook: { enabled: boolean; url: string; format: "json" | "alertmanager"; headers: Array<{ name: string; valueSet: boolean }> };
  ntfy: { enabled: boolean; url: string; tokenSet: boolean };
  smsForward: { enabled: boolean; intervalSecs: number };
}

export interface NotifyResponse {
  config: NotifyConfigView;
  status: {
    sent: Record<string, number>;
    failed: Record<string, number>;
    suppressed: Record<string, number>;
    dropped: number;
    lastError: { sink: string; error: string; ts: number } | null;
    lastSentAt: number;
    emailReady: boolean;
  };
  types: Array<{ type: EventType; default: boolean }>;
}

/* ── CellCore v7.0 Assurance, Diagnosis, Capacity & Shadow Policy Contracts ── */

export type AssuranceFamily = "v4" | "v6";
export type AssuranceVantage = "gateway" | "downstream";
export type AssuranceVerdict = "disconnected" | "unverified" | "verified" | "failed" | "stale" | "unsupported";
export type AssuranceService = "transport" | "dns" | "tcp" | "tls" | "http";
export type DiagnosisConfidence = "low" | "medium" | "high";

export interface AssuranceGeneration {
  boot: number;
  sim: number;
  bearer: number;
  mode: number;
}

export interface AssurancePath {
  family: AssuranceFamily;
  vantage: AssuranceVantage;
  generation: AssuranceGeneration;
  ageMs: number | null;
  expiresInMs: number | null;
  verdict: AssuranceVerdict;
  reasonCodes: string[];
}

export interface AssuranceResponse {
  schemaVersion: number;
  epoch: string;
  coverage: "gateway_transport" | "none" | string;
  paths: AssurancePath[];
}

export interface DiagnosisCandidate {
  cause: string;
  confidence: DiagnosisConfidence | string;
  supportingIds: number[];
  contraryId: number | null;
  nextCheck: string;
}

export interface AssuranceDiagnosis {
  ruleVersion: number;
  primaryAtOpen: string;
  rankedAtOpen: DiagnosisCandidate[];
  vetoCfunAtOpen: boolean;
  expiresInMs: number;
}

export interface AssuranceIncident {
  id: number;
  generation: AssuranceGeneration;
  family: AssuranceFamily;
  vantage: AssuranceVantage;
  service: AssuranceService | string;
  ageMs: number;
  endAgeMs: number | null;
  state: "open" | "recovered" | "retired" | string;
  nearbyEventIds: number[];
  reasonCodes: string[];
  diagnosis: AssuranceDiagnosis | null;
}

export interface AssuranceTransition {
  cursor: number;
  id: number;
  change: "opened" | "recovered" | "retired" | string;
  ageMs: number;
}

export interface AssuranceIncidentsResponse {
  schemaVersion: number;
  epoch: string;
  cursor: number;
  reset: boolean;
  lostSummaries: number;
  lostTransitions: number;
  incidents: AssuranceIncident[];
  transitions: AssuranceTransition[];
}

export interface RouterFamilyView {
  generation: AssuranceGeneration;
  lastSequence: number;
  verdict: AssuranceVerdict | string;
  ageMs: number | null;
  ttlMs: number | null;
  expiresInMs: number | null;
  owner: "router" | "none" | "unknown" | string;
  reasonCodes: string[];
}

export interface AssuranceRouterResponse {
  schemaVersion: number;
  epoch: string;
  refreshIntervalMs: number;
  maxTtlMs: number;
  native: boolean;
  shapingOwner: "router" | "none" | "unknown" | string;
  routerOwnershipProven: boolean;
  reporterBound: boolean;
  families: {
    v4: RouterFamilyView;
    v6: RouterFamilyView;
  };
}

export interface DirectionalRate {
  deliveredBps: number | null;
  scheduledBps: number | null;
  sustainableBps: number | null;
  sustainableRangeBps: [number, number] | null;
  basis: string;
  ageMs: number | null;
  qualifiedSamples: number;
  confidence: "none" | "low" | "medium" | "high" | string;
}

export interface PhyCapacityV7Fields {
  downlinkRate?: DirectionalRate | null;
  uplinkRate?: DirectionalRate | null;
}

export interface ShadowPolicyStatus {
  actionId: number;
  effectiveMode: "observe" | "recommend" | "assist" | "autonomous" | string;
  allowedToWrite: boolean;
  wouldRecommend: boolean;
  policyRevision: number;
  expiresInMs: number;
  owner: string;
  routerOwnershipProven: boolean;
  denial: string | null;
  reductionPermille: number;
  baselineUlMbps: number;
  proposedUlMbps: number;
}

const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === "object" && !Array.isArray(v));
const optNum = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const reqStr = (v: unknown, fb = ""): string => (typeof v === "string" ? v : fb);
const strArr = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const numArr = (v: unknown): number[] => (Array.isArray(v) ? v.filter((x): x is number => typeof x === "number" && Number.isFinite(x)) : []);

const VALID_VERDICTS = new Set<string>(["disconnected", "unverified", "verified", "failed", "stale", "unsupported"]);

function parseGeneration(v: unknown): AssuranceGeneration {
  const o = isObj(v) ? v : {};
  return {
    boot: optNum(o.boot) ?? 0,
    sim: optNum(o.sim) ?? 0,
    bearer: optNum(o.bearer) ?? 0,
    mode: optNum(o.mode) ?? 0,
  };
}

export function parseAssuranceResponse(v: unknown): AssuranceResponse | null {
  if (!isObj(v)) return null;
  const schemaVersion = optNum(v.schemaVersion);
  const epoch = reqStr(v.epoch);
  if (schemaVersion == null || !epoch || !Array.isArray(v.paths)) return null;
  const paths: AssurancePath[] = [];
  for (const item of v.paths) {
    if (!isObj(item)) continue;
    const family = item.family === "v4" || item.family === "v6" ? item.family : null;
    const vantage = item.vantage === "gateway" || item.vantage === "downstream" ? item.vantage : null;
    const verdict = typeof item.verdict === "string" && VALID_VERDICTS.has(item.verdict) ? (item.verdict as AssuranceVerdict) : null;
    if (!family || !vantage || !verdict) continue;
    paths.push({
      family,
      vantage,
      generation: parseGeneration(item.generation),
      ageMs: optNum(item.ageMs),
      expiresInMs: optNum(item.expiresInMs),
      verdict,
      reasonCodes: strArr(item.reasonCodes),
    });
  }
  return {
    schemaVersion,
    epoch,
    coverage: reqStr(v.coverage, "none"),
    paths,
  };
}

function parseDiagnosis(v: unknown): AssuranceDiagnosis | null {
  if (!isObj(v)) return null;
  const ruleVersion = optNum(v.ruleVersion);
  if (ruleVersion == null) return null;
  const rankedRaw = Array.isArray(v.rankedAtOpen) ? v.rankedAtOpen : [];
  const rankedAtOpen: DiagnosisCandidate[] = [];
  for (const c of rankedRaw) {
    if (!isObj(c)) continue;
    const cause = reqStr(c.cause);
    if (!cause) continue;
    rankedAtOpen.push({
      cause,
      confidence: reqStr(c.confidence, "low"),
      supportingIds: numArr(c.supportingIds),
      contraryId: optNum(c.contraryId),
      nextCheck: reqStr(c.nextCheck),
    });
  }
  return {
    ruleVersion,
    primaryAtOpen: reqStr(v.primaryAtOpen, "unknown"),
    rankedAtOpen,
    vetoCfunAtOpen: v.vetoCfunAtOpen === true,
    expiresInMs: Math.max(0, optNum(v.expiresInMs) ?? 0),
  };
}

export function parseAssuranceIncidentsResponse(v: unknown): AssuranceIncidentsResponse | null {
  if (!isObj(v)) return null;
  const schemaVersion = optNum(v.schemaVersion);
  const epoch = reqStr(v.epoch);
  if (schemaVersion == null || !epoch || !Array.isArray(v.incidents) || !Array.isArray(v.transitions)) return null;
  const incidents: AssuranceIncident[] = [];
  for (const item of v.incidents) {
    if (!isObj(item)) continue;
    const id = optNum(item.id);
    const family = item.family === "v4" || item.family === "v6" ? item.family : null;
    const vantage = item.vantage === "gateway" || item.vantage === "downstream" ? item.vantage : null;
    if (id == null || !family || !vantage) continue;
    incidents.push({
      id,
      generation: parseGeneration(item.generation),
      family,
      vantage,
      service: reqStr(item.service, "transport"),
      ageMs: Math.max(0, optNum(item.ageMs) ?? 0),
      endAgeMs: optNum(item.endAgeMs),
      state: reqStr(item.state, "open"),
      nearbyEventIds: numArr(item.nearbyEventIds),
      reasonCodes: strArr(item.reasonCodes),
      diagnosis: parseDiagnosis(item.diagnosis),
    });
  }
  const transitions: AssuranceTransition[] = [];
  for (const t of v.transitions) {
    if (!isObj(t)) continue;
    const cursor = optNum(t.cursor);
    const id = optNum(t.id);
    if (cursor == null || id == null) continue;
    transitions.push({
      cursor,
      id,
      change: reqStr(t.change),
      ageMs: Math.max(0, optNum(t.ageMs) ?? 0),
    });
  }
  return {
    schemaVersion,
    epoch,
    cursor: optNum(v.cursor) ?? 0,
    reset: v.reset === true,
    lostSummaries: optNum(v.lostSummaries) ?? 0,
    lostTransitions: optNum(v.lostTransitions) ?? 0,
    incidents,
    transitions,
  };
}

function parseRouterFamily(v: unknown): RouterFamilyView | null {
  if (!isObj(v)) return null;
  return {
    generation: parseGeneration(v.generation),
    lastSequence: optNum(v.lastSequence) ?? 0,
    verdict: reqStr(v.verdict, "unverified"),
    ageMs: optNum(v.ageMs),
    ttlMs: optNum(v.ttlMs),
    expiresInMs: optNum(v.expiresInMs),
    owner: reqStr(v.owner, "unknown"),
    reasonCodes: strArr(v.reasonCodes),
  };
}

export function parseAssuranceRouterResponse(v: unknown): AssuranceRouterResponse | null {
  if (!isObj(v) || !isObj(v.families)) return null;
  const schemaVersion = optNum(v.schemaVersion);
  const epoch = reqStr(v.epoch);
  const v4 = parseRouterFamily(v.families.v4);
  const v6 = parseRouterFamily(v.families.v6);
  if (schemaVersion == null || !epoch || !v4 || !v6) return null;
  return {
    schemaVersion,
    epoch,
    refreshIntervalMs: optNum(v.refreshIntervalMs) ?? 60_000,
    maxTtlMs: optNum(v.maxTtlMs) ?? 180_000,
    native: v.native === true,
    shapingOwner: reqStr(v.shapingOwner, "unknown"),
    routerOwnershipProven: v.routerOwnershipProven === true,
    reporterBound: v.reporterBound === true,
    families: { v4, v6 },
  };
}

export function parseDirectionalRate(v: unknown): DirectionalRate | null {
  if (!isObj(v)) return null;
  const rangeRaw = Array.isArray(v.sustainableRangeBps) && v.sustainableRangeBps.length === 2 ? v.sustainableRangeBps : null;
  const lo = rangeRaw ? optNum(rangeRaw[0]) : null;
  const hi = rangeRaw ? optNum(rangeRaw[1]) : null;
  return {
    deliveredBps: optNum(v.deliveredBps),
    scheduledBps: optNum(v.scheduledBps),
    sustainableBps: optNum(v.sustainableBps),
    sustainableRangeBps: lo != null && hi != null ? [lo, hi] : null,
    basis: reqStr(v.basis, "unavailable"),
    ageMs: optNum(v.ageMs),
    qualifiedSamples: optNum(v.qualifiedSamples) ?? 0,
    confidence: reqStr(v.confidence, "none"),
  };
}

export function parseShadowPolicy(v: unknown): ShadowPolicyStatus | null {
  if (!isObj(v)) return null;
  if (typeof v.effectiveMode !== "string") return null;
  return {
    actionId: optNum(v.actionId) ?? 0,
    effectiveMode: v.effectiveMode,
    allowedToWrite: v.allowedToWrite === true,
    wouldRecommend: v.wouldRecommend === true,
    policyRevision: optNum(v.policyRevision) ?? 1,
    expiresInMs: Math.max(0, optNum(v.expiresInMs) ?? 0),
    owner: reqStr(v.owner, "unknown"),
    routerOwnershipProven: v.routerOwnershipProven === true,
    denial: typeof v.denial === "string" ? v.denial : null,
    reductionPermille: optNum(v.reductionPermille) ?? 0,
    baselineUlMbps: optNum(v.baselineUlMbps) ?? 0,
    proposedUlMbps: optNum(v.proposedUlMbps) ?? 0,
  };
}
