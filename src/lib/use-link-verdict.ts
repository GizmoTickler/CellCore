import { useEffect, useMemo, useState } from "react";
import { linkVerdict, sessionState, type LinkVerdict } from "./link-verdict.ts";
import { useObsStore } from "../stores/obs-store";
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

  // Probe freshness depends on the clock: re-evaluate every 30 s even when no frame arrives.
  const [clock, setClock] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setClock(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, []);

  return useMemo(() => {
    const hasServing = Boolean(serving && serving.rat && serving.rat !== "UNKNOWN" && serving.band && serving.band !== "-");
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
      now: Math.max(clock, probes.length ? probes[probes.length - 1].ts : 0),
      failoverActive,
    });
  }, [wsStatus, stale, everConnected, hydrated, modemAnswering, serving, operator, pccBand, session, cfun, probes, probeHost, clock, failoverActive]);
}
