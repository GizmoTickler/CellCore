import test from "node:test";
import assert from "node:assert/strict";
import { linkVerdict, nextAssuranceRefreshMs } from "../link-verdict.ts";
import {
  cancelBody,
  keepBody,
  keepRefusedCleanupOnly,
  keepRefusedTrialChanged,
  parsePending,
  parseStatus,
  rollbackStorageError,
} from "../radio-trial.ts";
import {
  parseAssuranceIncidentsResponse,
  parseAssuranceResponse,
  parseAssuranceRouterResponse,
  parseDirectionalRate,
  parseShadowPolicy,
} from "../../types/obs.ts";

const NOW = 1_800_000_000_000;
const probes = (pattern, latency = 38) =>
  [...pattern].map((c, i, all) => ({
    ok: c === "1",
    latency: c === "1" ? latency : 0,
    ts: NOW - (all.length - i) * 5_000,
  }));

const GEN = { boot: 1, sim: 1, bearer: 1, mode: 1 };

const ASSURANCE_VERIFIED = {
  schemaVersion: 1,
  epoch: "ep-v7",
  coverage: "gateway_transport",
  paths: [
    { family: "v4", vantage: "gateway", generation: GEN, ageMs: 1000, expiresInMs: 30_000, verdict: "verified", reasonCodes: ["transport_pass"] },
    { family: "v4", vantage: "downstream", generation: GEN, ageMs: 2000, expiresInMs: 50_000, verdict: "verified", reasonCodes: ["router_pass"] },
    { family: "v6", vantage: "gateway", generation: GEN, ageMs: 1000, expiresInMs: 30_000, verdict: "verified", reasonCodes: ["transport_pass"] },
    { family: "v6", vantage: "downstream", generation: GEN, ageMs: 2000, expiresInMs: 50_000, verdict: "verified", reasonCodes: ["router_pass"] },
  ],
};

const ROUTER_VERIFIED = {
  schemaVersion: 1,
  epoch: "ep-v7",
  refreshIntervalMs: 60_000,
  maxTtlMs: 180_000,
  native: true,
  shapingOwner: "none",
  routerOwnershipProven: true,
  reporterBound: true,
  families: {
    v4: { generation: GEN, lastSequence: 10, verdict: "verified", ageMs: 2000, ttlMs: 60_000, expiresInMs: 58_000, owner: "none", reasonCodes: ["router_pass"] },
    v6: { generation: GEN, lastSequence: 10, verdict: "verified", ageMs: 2000, ttlMs: 60_000, expiresInMs: 58_000, owner: "none", reasonCodes: ["router_pass"] },
  },
};

const BASE = {
  wsStatus: "connected",
  stale: false,
  everConnected: true,
  hydrated: true,
  hasServing: true,
  rat: "NR5G-SA",
  operator: "Carrier",
  band: "n41",
  session: "up",
  cfun: 1,
  rsrp: -84,
  sinr: 18,
  probes: probes("111111"),
  probeHost: "1.1.1.1",
  now: NOW,
  failoverActive: false,
};

test("v7 assurance: missing endpoint marks v6 fallback as limited evidence", () => {
  const v = linkVerdict({ ...BASE, assurance: null });
  assert.equal(v.state, "online");
  assert.equal(v.evidenceMode, "v6_limited");
  assert.equal(v.gateway.label, "Limited evidence");
  assert.equal(v.downstream.label, "Not reported");
  assert.equal(v.management.live, true);
});

test("v7 assurance: unknown schemaVersion never reports v7 verified", () => {
  const v = linkVerdict({
    ...BASE,
    assurance: { ...ASSURANCE_VERIFIED, schemaVersion: 99 },
    assuranceReceivedAt: NOW,
  });
  assert.equal(v.evidenceMode, "v6_limited");
  assert.equal(v.gateway.label, "Unsupported schema");
  assert.equal(v.downstream.label, "Not reported");
});

test("v7 assurance: no SIM / no serving cell overrides to no-service", () => {
  const v = linkVerdict({
    ...BASE,
    hasServing: false,
    rsrp: null,
    sinr: null,
    assurance: ASSURANCE_VERIFIED,
    assuranceReceivedAt: NOW,
  });
  assert.equal(v.state, "no-service");
  assert.equal(v.tone, "bad");
  assert.equal(v.dockLabel, "Offline");
});

test("v7 assurance: unknown client IPv4 (passthrough + unverified downstream) never produces false green", () => {
  const passthroughAssurance = {
    schemaVersion: 1,
    epoch: "ep-v7",
    coverage: "gateway_transport",
    paths: [
      { family: "v4", vantage: "gateway", generation: GEN, ageMs: null, expiresInMs: null, verdict: "unsupported", reasonCodes: ["passthrough"] },
      { family: "v4", vantage: "downstream", generation: GEN, ageMs: null, expiresInMs: null, verdict: "unverified", reasonCodes: ["no_router_evidence"] },
      { family: "v6", vantage: "gateway", generation: GEN, ageMs: 1000, expiresInMs: 30_000, verdict: "verified", reasonCodes: ["transport_pass"] },
      { family: "v6", vantage: "downstream", generation: GEN, ageMs: 1000, expiresInMs: 30_000, verdict: "verified", reasonCodes: ["router_pass"] },
    ],
  };
  const v = linkVerdict({
    ...BASE,
    assurance: passthroughAssurance,
    assuranceReceivedAt: NOW,
  });
  assert.equal(v.evidenceMode, "v7_assurance");
  assert.equal(v.gateway.label, "Verified (IPv6)");
  assert.equal(v.gateway.tone, "good");
  assert.equal(v.downstream.label, "Partial");
  assert.equal(v.downstream.tone, "warn");
  assert.equal(v.state, "degraded");
  assert.equal(v.headline, "Client path unverified");
  assert.match(v.downstream.detail, /IPv4 is unverified/i);
});

test("v7 assurance: DNS degradation incident surfaces DNS degraded and vetoCfunAtOpen", () => {
  const incPage = parseAssuranceIncidentsResponse({
    schemaVersion: 1,
    epoch: "ep-v7",
    cursor: 1,
    reset: false,
    lostSummaries: 0,
    lostTransitions: 0,
    incidents: [
      {
        id: 71,
        generation: GEN,
        family: "v4",
        vantage: "downstream",
        service: "dns",
        ageMs: 5000,
        endAgeMs: null,
        state: "open",
        nearbyEventIds: [101],
        reasonCodes: ["downstream_failure_streak"],
        diagnosis: {
          ruleVersion: 1,
          primaryAtOpen: "dns",
          rankedAtOpen: [
            { cause: "dns", confidence: "high", supportingIds: [101, 102], contraryId: null, nextCheck: "verify_dns_resolver_with_working_ip" },
          ],
          vetoCfunAtOpen: true,
          expiresInMs: 25_000,
        },
      },
    ],
    transitions: [{ cursor: 1, id: 71, change: "opened", ageMs: 5000 }],
  });
  assert.ok(incPage);
  assert.equal(incPage.incidents[0].diagnosis?.vetoCfunAtOpen, true);

  const v = linkVerdict({
    ...BASE,
    assurance: ASSURANCE_VERIFIED,
    assuranceReceivedAt: NOW,
    routerAssurance: ROUTER_VERIFIED,
    incidents: incPage.incidents,
  });
  assert.equal(v.state, "degraded");
  assert.equal(v.headline, "DNS degraded");
  assert.equal(v.tone, "warn");
});

test("v7 assurance: verified router report + verified gateway yields Online", () => {
  const v = linkVerdict({
    ...BASE,
    assurance: ASSURANCE_VERIFIED,
    assuranceReceivedAt: NOW,
    routerAssurance: ROUTER_VERIFIED,
    pendingTrial: true,
  });
  assert.equal(v.state, "online");
  assert.equal(v.headline, "Online");
  assert.equal(v.tone, "good");
  assert.equal(v.gateway.label, "Verified");
  assert.equal(v.downstream.label, "Verified");
  assert.equal(v.downstream.owner, "none");
});

test("v7 assurance: passthrough IPv4-only verified router + verified gateway IPv6 yields Online", () => {
  const ptAssurance = {
    schemaVersion: 1,
    epoch: "ep-v7",
    coverage: "gateway_transport",
    paths: [
      { family: "v4", vantage: "gateway", generation: GEN, ageMs: null, expiresInMs: null, verdict: "unsupported", reasonCodes: ["passthrough"] },
      { family: "v4", vantage: "downstream", generation: GEN, ageMs: 1000, expiresInMs: 119_000, verdict: "verified", reasonCodes: ["router_pass"] },
      { family: "v6", vantage: "gateway", generation: GEN, ageMs: 1000, expiresInMs: 122_000, verdict: "verified", reasonCodes: ["transport_pass"] },
      { family: "v6", vantage: "downstream", generation: GEN, ageMs: null, expiresInMs: null, verdict: "unsupported", reasonCodes: ["passthrough"] },
    ],
  };
  const ptRouter = {
    ...ROUTER_VERIFIED,
    shapingOwner: "router",
    routerOwnershipProven: true,
    families: {
      v4: { generation: GEN, lastSequence: 10, verdict: "verified", ageMs: 1000, ttlMs: 120_000, expiresInMs: 119_000, owner: "router", reasonCodes: ["router_pass"] },
      v6: { generation: GEN, lastSequence: 0, verdict: "unsupported", ageMs: null, ttlMs: null, expiresInMs: null, owner: "unknown", reasonCodes: ["passthrough"] },
    },
  };
  const v = linkVerdict({
    ...BASE,
    assurance: ptAssurance,
    assuranceReceivedAt: NOW,
    routerAssurance: ptRouter,
  });
  assert.equal(v.state, "online");
  assert.equal(v.headline, "Online");
  assert.equal(v.tone, "good");
  assert.equal(v.gateway.label, "Verified (IPv6)");
  assert.equal(v.downstream.label, "Verified (IPv4)");
  assert.equal(v.downstream.owner, "router");
});

test("v7 assurance: nextAssuranceRefreshMs refreshes before standby & failover TTLs without breaking short-ttl expiry", () => {
  assert.equal(nextAssuranceRefreshMs(null), 15_000);
  // Standby (123s TTL) -> capped at 15s
  assert.equal(
    nextAssuranceRefreshMs({
      ...ASSURANCE_VERIFIED,
      paths: [{ ...ASSURANCE_VERIFIED.paths[0], expiresInMs: 123_000 }],
    }),
    15_000
  );
  // Failover (13s TTL -> 60% = 7.8s < 13s)
  assert.equal(
    nextAssuranceRefreshMs({
      ...ASSURANCE_VERIFIED,
      paths: [{ ...ASSURANCE_VERIFIED.paths[0], expiresInMs: 13_000 }],
    }),
    7_800
  );
  // Short TTL (3s) -> clamped at 5s so client-side expiry remains observable
  assert.equal(
    nextAssuranceRefreshMs({
      ...ASSURANCE_VERIFIED,
      paths: [{ ...ASSURANCE_VERIFIED.paths[0], expiresInMs: 3_000 }],
    }),
    5_000
  );
  // Already expired (0 ms) -> falls back to 15s (never busy-loops)
  assert.equal(
    nextAssuranceRefreshMs({
      ...ASSURANCE_VERIFIED,
      paths: [{ ...ASSURANCE_VERIFIED.paths[0], expiresInMs: 0 }],
    }),
    15_000
  );
});

test("v7 assurance: client-side expiresInMs expiry transitions verified to stale without new frames", () => {
  const shortAssurance = {
    ...ASSURANCE_VERIFIED,
    paths: ASSURANCE_VERIFIED.paths.map((p) => ({ ...p, expiresInMs: 1_000 })),
  };
  const fresh = linkVerdict({
    ...BASE,
    assurance: shortAssurance,
    assuranceReceivedAt: NOW,
    now: NOW + 500,
  });
  assert.equal(fresh.state, "online");
  assert.equal(fresh.gateway.expiresInMs, 500);

  const expired = linkVerdict({
    ...BASE,
    assurance: shortAssurance,
    assuranceReceivedAt: NOW,
    now: NOW + 1_000,
  });
  assert.equal(expired.state, "degraded");
  assert.equal(expired.headline, "Assurance expired");
  assert.equal(expired.tone, "warn");
  assert.equal(expired.gateway.v4Verdict, "stale");
  assert.equal(expired.downstream.v4Verdict, "stale");
});

test("v7 assurance: stale management stream is reported separately from cellular link", () => {
  const v = linkVerdict({
    ...BASE,
    stale: true,
    assurance: ASSURANCE_VERIFIED,
    assuranceReceivedAt: NOW,
  });
  assert.equal(v.state, "console-stale");
  assert.equal(v.management.live, false);
  assert.equal(v.management.label, "Stale");
  assert.equal(v.dockLabel, "Stale");
});

test("v7 decoders: directional rates keep sustainable null when unqualified and shadow policy never writes", () => {
  assert.ok(parseAssuranceResponse(ASSURANCE_VERIFIED));
  assert.ok(parseAssuranceRouterResponse(ROUTER_VERIFIED));
  const rate = parseDirectionalRate({
    deliveredBps: 142_000_000,
    scheduledBps: null,
    sustainableBps: null,
    sustainableRangeBps: null,
    basis: "primaryInterfaceCounter",
    ageMs: 1000,
    qualifiedSamples: 0,
    confidence: "none",
  });
  assert.equal(rate?.deliveredBps, 142_000_000);
  assert.equal(rate?.sustainableBps, null);
  assert.equal(rate?.scheduledBps, null);

  const policy = parseShadowPolicy({
    actionId: 42,
    effectiveMode: "recommend",
    allowedToWrite: false,
    wouldRecommend: true,
    policyRevision: 1,
    expiresInMs: 45_000,
    owner: "modem",
    routerOwnershipProven: true,
    denial: null,
    reductionPermille: 100,
    baselineUlMbps: 50.0,
    proposedUlMbps: 45.0,
  });
  assert.equal(policy?.effectiveMode, "recommend");
  assert.equal(policy?.allowedToWrite, false);
  assert.equal(policy?.reductionPermille, 100);
});

test("v7 radio trial: reviewToken, cleanupOnly, recoveryBlocked, and conflict helpers", () => {
  const parsed = parsePending({
    id: "abc123",
    what: ["bands"],
    windowSecs: 90,
    remainingSecs: 80,
    startedAt: 100,
    deadlineAt: 190,
    revision: 3,
    reviewToken: "abc123:3:deadbeef",
    cleanupOnly: true,
    cleanupOutcome: "revert",
  });
  assert.equal(parsed?.reviewToken, "abc123:3:deadbeef");
  assert.equal(parsed?.revision, 3);
  assert.equal(parsed?.cleanupOnly, true);
  assert.equal(parsed?.cleanupOutcome, "revert");

  const st = parseStatus({ pendingRevert: null, lastRevert: null, defaultConfirmSecs: 90, recoveryBlocked: true });
  assert.equal(st.recoveryBlocked, true);

  assert.deepEqual(JSON.parse(keepBody(false, "tok-1")), { reviewToken: "tok-1" });
  assert.deepEqual(JSON.parse(keepBody(true, "tok-1")), { reviewToken: "tok-1", force: true });
  assert.deepEqual(JSON.parse(cancelBody("tok-1")), { reviewToken: "tok-1" });
  assert.equal(keepRefusedTrialChanged(409, { code: "trial_changed" }), true);
  assert.equal(keepRefusedCleanupOnly(409, { code: "cleanup_only" }), true);
  assert.equal(rollbackStorageError(507, { code: "rollback_storage" }), true);
});
