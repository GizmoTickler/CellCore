import { useEffect, useMemo, useState } from "react";
import { linkVerdict, sessionState, type LinkVerdict } from "./link-verdict.ts";
import { useObsStore } from "../stores/obs-store";
import { useRevertStore } from "../stores/revert-store";
import { useWsStore } from "../stores/ws-store";

/**
 * The one link verdict, computed from the live stores. The Status headline, the sidebar capsule,
 * the header pill and the dock status line all call this, so they always agree.
 */
export function useLinkVerdict(): LinkVerdict {
  const wsStatus = useWsStore((s) => s.status);
  const stale = useWsStore((s) => s.stale);
  const everConnected = useWsStore((s) => s.lastFrameAt != null);
  const hydrated = useWsStore((s) => s.hydrated);
  const modemAnswering = useWsStore((s) => s.modem?.answering ?? null);
  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const operator = useWsStore((s) => s.modem?.operator ?? null);
  const pccBand = useWsStore((s) => s.modem?.carriers?.find((c) => c.role === "PCC")?.band ?? null);
  const session = useWsStore((s) => sessionState(s.modem?.bearers));
  const cfun = useWsStore((s) => s.modem?.identity?.cfun ?? null);
  const probes = useWsStore((s) => s.pingHistory);
  const probeHost = useWsStore((s) => s.ping?.host || null);
  const failoverActive = useObsStore((s) => (s.failover ? Boolean(s.failover.active) : null));
  const assurance = useObsStore((s) => s.assurance);
  const assuranceReceivedAt = useObsStore((s) => s.assuranceReceivedAt);
  const routerAssurance = useObsStore((s) => s.routerAssurance);
  const incidents = useObsStore((s) => s.incidents);
  const pendingTrial = useRevertStore((s) => s.pending != null);

  // Probe & assurance freshness depend on the clock: re-evaluate every 30s and right when expiresInMs elapses.
  const [clock, setClock] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setClock(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    if (!assurance || assuranceReceivedAt == null) return;
    let soonestMs: number | null = null;
    for (const p of assurance.paths) {
      if (p.expiresInMs != null && p.expiresInMs > 0) {
        const rem = Math.max(0, assuranceReceivedAt + p.expiresInMs - Date.now());
        if (rem > 0 && (soonestMs == null || rem < soonestMs)) soonestMs = rem;
      }
    }
    if (soonestMs == null) return;
    const t = window.setTimeout(() => setClock(Date.now()), soonestMs + 25);
    return () => window.clearTimeout(t);
  }, [assurance, assuranceReceivedAt]);

  return useMemo(() => {
    const hasServing = Boolean(serving && serving.rat && serving.rat !== "UNKNOWN" && serving.band && serving.band !== "-");
    const lastProbeTs = probes.length ? probes[probes.length - 1].ts : 0;
    const now = Math.max(clock, lastProbeTs, assuranceReceivedAt ?? 0);
    return linkVerdict({
      wsStatus,
      stale,
      everConnected,
      hydrated,
      modemAnswering,
      hasServing,
      rat: serving?.rat ?? null,
      operator,
      band: pccBand ?? serving?.band ?? null,
      session,
      cfun,
      rsrp: serving?.rsrp ?? null,
      sinr: serving?.sinr ?? null,
      probes,
      probeHost,
      now,
      failoverActive,
      assurance,
      assuranceReceivedAt,
      routerAssurance,
      incidents,
      pendingTrial,
    });
  }, [
    wsStatus,
    stale,
    everConnected,
    hydrated,
    modemAnswering,
    serving,
    operator,
    pccBand,
    session,
    cfun,
    probes,
    probeHost,
    clock,
    failoverActive,
    assurance,
    assuranceReceivedAt,
    routerAssurance,
    incidents,
    pendingTrial,
  ]);
}
