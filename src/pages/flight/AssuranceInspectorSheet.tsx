import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock, ShieldAlert } from "lucide-react";
import { StatusPill, type PillTone } from "@/components/shell/OrbitalPrimitives";
import { InspectorSheet } from "@/components/ui";
import { NO_DATA } from "@/lib/format";
import type { LinkVerdict, VerdictTone } from "@/lib/link-verdict";
import type {
  AssuranceIncident,
  AssurancePath,
  AssuranceResponse,
  AssuranceRouterResponse,
  AssuranceTransition,
} from "@/types/obs";

interface Props {
  open: boolean;
  onClose: () => void;
  verdict: LinkVerdict;
  assurance: AssuranceResponse | null;
  assuranceReceivedAt: number | null;
  routerAssurance: AssuranceRouterResponse | null;
  incidents: AssuranceIncident[];
  transitions: AssuranceTransition[];
  incidentsReceivedAt: number | null;
  onRefresh: () => Promise<void>;
}

const pillTone = (t: VerdictTone): PillTone => (t === "muted" ? "neutral" : t);

function pathTone(verdict: string): PillTone {
  if (verdict === "verified") return "good";
  if (verdict === "failed" || verdict === "disconnected") return "bad";
  if (verdict === "stale" || verdict === "unverified") return "warn";
  return "neutral";
}

function fmtMs(ms: number | null | undefined): string {
  if (ms == null) return NO_DATA;
  if (ms <= 0) return "0s";
  const s = Math.ceil(ms / 1000);
  return s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
}

function fmtLabel(raw: string): string {
  return raw.replace(/_/g, " ");
}

function livePathTimes(p: AssurancePath, receivedAt: number | null, now: number) {
  const elapsed = receivedAt != null ? Math.max(0, now - receivedAt) : 0;
  const expiresInMs = p.expiresInMs == null ? null : Math.max(0, p.expiresInMs - elapsed);
  const ageMs = p.ageMs == null ? null : p.ageMs + elapsed;
  const expired = (p.verdict === "verified" || p.verdict === "failed") && expiresInMs === 0;
  return {
    verdict: expired ? "stale" : p.verdict,
    ageMs,
    expiresInMs,
    reasonCodes: expired ? ["expired"] : p.reasonCodes,
  };
}

export function AssuranceInspectorSheet({
  open,
  onClose,
  verdict,
  assurance,
  assuranceReceivedAt,
  routerAssurance,
  incidents,
  transitions,
  incidentsReceivedAt,
  onRefresh,
}: Props) {
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    if (!open) return;
    setNow(Date.now());
    const id = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(id);
  }, [open]);

  const activeIncident =
    incidents.find((inc) => inc.id === selectedId) ?? incidents[0] ?? null;

  const incElapsed = incidentsReceivedAt != null ? Math.max(0, now - incidentsReceivedAt) : 0;

  function onTimelineKey(e: React.KeyboardEvent, idx: number) {
    if (incidents.length === 0) return;
    const nextIdx =
      e.key === "ArrowDown"
        ? (idx + 1) % incidents.length
        : e.key === "ArrowUp"
          ? (idx - 1 + incidents.length) % incidents.length
          : e.key === "Home"
            ? 0
            : e.key === "End"
              ? incidents.length - 1
              : null;
    if (nextIdx == null) return;
    e.preventDefault();
    setSelectedId(incidents[nextIdx].id);
  }

  return (
    <InspectorSheet
      open={open}
      onClose={onClose}
      title="Assurance Paths & Incident Diagnosis"
      subtitle="Client-tracked path TTLs, upstream router observations, and ranked explanations"
      footer={
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] text-muted">
            {verdict.evidenceMode === "v6_limited" ? "v6 limited evidence mode" : "v7 server assurance active"}
          </span>
          <button
            type="button"
            disabled={refreshing}
            onClick={() => {
              setRefreshing(true);
              void onRefresh().finally(() => setRefreshing(false));
            }}
            className="og-btn og-btn-sm"
          >
            {refreshing ? "Refreshing…" : "Refresh Assurance"}
          </button>
        </div>
      }
    >
      <div className="space-y-4 text-xs">
        <div className="rounded-xl border border-rule bg-raised/70 p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-ink">Combined Service Verdict</span>
            <StatusPill tone={pillTone(verdict.tone)} dot>
              {verdict.headline}
            </StatusPill>
          </div>
          <p className="mt-1 text-ink-2">{verdict.detail}</p>
        </div>

        <section className="space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-ink">Address Family &amp; Vantage Matrix</h3>
            <span className="font-mono text-[10px] text-muted">
              {assurance ? `coverage: ${assurance.coverage}` : "no assurance snapshot"}
            </span>
          </div>
          {assurance && assurance.paths.length > 0 ? (
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {assurance.paths.map((p) => {
                const live = livePathTimes(p, assuranceReceivedAt, now);
                return (
                  <div
                    key={`${p.family}-${p.vantage}`}
                    data-testid={`assurance-path-${p.family}-${p.vantage}`}
                    className="rounded-xl border border-rule bg-raised/70 p-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold uppercase text-ink">
                        {p.family} · {p.vantage}
                      </span>
                      <StatusPill tone={pathTone(live.verdict)} dot mono>
                        {live.verdict}
                      </StatusPill>
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[11px] text-muted">
                      <span>age {fmtMs(live.ageMs)}</span>
                      <span>ttl {live.expiresInMs === 0 ? "expired" : fmtMs(live.expiresInMs)}</span>
                      <span>gen {p.generation.boot}.{p.generation.sim}.{p.generation.bearer}.{p.generation.mode}</span>
                    </div>
                    {live.reasonCodes.length > 0 && (
                      <div className="mt-1 text-[11px] text-ink-2">{live.reasonCodes.map(fmtLabel).join(", ")}</div>
                    )}
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="rounded-xl border border-dashed border-rule p-3 text-muted">
              Server assurance endpoint unavailable or unpopulated; console falls back to v6 probe heuristics with limited evidence.
            </p>
          )}
        </section>

        {routerAssurance && (
          <section className="rounded-xl border border-rule bg-raised/70 p-3 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="font-semibold text-ink">Upstream Router Observation</h3>
              <StatusPill tone={routerAssurance.reporterBound ? "good" : "neutral"} mono>
                {routerAssurance.reporterBound ? "Reporter bound" : "No reporter"}
              </StatusPill>
            </div>
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-ink-2">
              <span>Shaping owner: <strong className="font-mono text-ink">{routerAssurance.shapingOwner}</strong></span>
              <span>Ownership proven: <strong className="font-mono text-ink">{routerAssurance.routerOwnershipProven ? "yes" : "no"}</strong></span>
              <span>v4 seq #{routerAssurance.families.v4.lastSequence}</span>
              <span>v6 seq #{routerAssurance.families.v6.lastSequence}</span>
            </div>
          </section>
        )}

        <section className="space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-ink">Incident Timeline &amp; Diagnosis</h3>
            <span className="font-mono text-[10px] text-muted">{incidents.length} recorded</span>
          </div>

          {incidents.length === 0 ? (
            <div className="flex items-center gap-2 rounded-xl border border-dashed border-rule p-3 text-muted">
              <CheckCircle2 className="h-4 w-4 text-good" aria-hidden />
              No assurance incidents recorded in this epoch.
            </div>
          ) : (
            <div className="space-y-2">
              <div
                role="listbox"
                aria-label="Assurance incident timeline"
                className="max-h-52 space-y-1.5 overflow-y-auto pr-1"
              >
                {incidents.map((inc, idx) => {
                  const selected = activeIncident?.id === inc.id;
                  return (
                    <button
                      key={inc.id}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      onClick={() => setSelectedId(inc.id)}
                      onKeyDown={(e) => onTimelineKey(e, idx)}
                      className={`flex w-full items-center justify-between gap-2 rounded-xl border px-3 py-2 text-left transition ${
                        selected ? "border-accent bg-accent-soft/50" : "border-rule bg-raised/70 hover:bg-fill"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 font-semibold text-ink">
                          <span className="font-mono">#{inc.id}</span>
                          <span className="uppercase">{inc.family}</span>
                          <span>{inc.vantage}</span>
                          <span>· {inc.service}</span>
                        </div>
                        <div className="truncate text-[11px] text-muted">
                          Primary: {fmtLabel(inc.diagnosis?.primaryAtOpen ?? "unknown")} · opened {fmtMs(inc.ageMs + incElapsed)} ago
                        </div>
                      </div>
                      <StatusPill tone={inc.state === "open" ? "bad" : inc.state === "recovered" ? "good" : "neutral"} mono>
                        {inc.state}
                      </StatusPill>
                    </button>
                  );
                })}
              </div>

              {activeIncident && (
                <div className="rounded-xl border border-rule bg-raised/70 p-3 space-y-2.5" data-testid="incident-diagnosis-detail">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-semibold text-ink">
                      {activeIncident.state === "open" ? (
                        <AlertTriangle className="h-4 w-4 text-bad" aria-hidden />
                      ) : (
                        <Clock className="h-4 w-4 text-muted" aria-hidden />
                      )}
                      <span>
                        Incident #{activeIncident.id} ({activeIncident.family.toUpperCase()} {activeIncident.vantage} {activeIncident.service})
                      </span>
                    </div>
                    {activeIncident.diagnosis?.vetoCfunAtOpen && (
                      <StatusPill tone="warn" mono>
                        <ShieldAlert className="h-3 w-3" aria-hidden />
                        CFUN vetoed (DNS-only)
                      </StatusPill>
                    )}
                  </div>

                  {activeIncident.diagnosis ? (
                    <>
                      <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-ink-2">
                        <span>
                          Primary cause: <strong className="font-mono text-ink">{fmtLabel(activeIncident.diagnosis.primaryAtOpen)}</strong>
                        </span>
                        <span>Rule v{activeIncident.diagnosis.ruleVersion}</span>
                        <span>
                          Validity:{" "}
                          <strong className="tabular font-mono text-ink">
                            {fmtMs(Math.max(0, activeIncident.diagnosis.expiresInMs - incElapsed))}
                          </strong>
                        </span>
                      </div>

                      {activeIncident.diagnosis.rankedAtOpen.length > 0 ? (
                        <ul className="space-y-1.5">
                          {activeIncident.diagnosis.rankedAtOpen.map((c, idx) => (
                            <li key={`${c.cause}-${idx}`} className="rounded-lg border border-rule bg-fill/60 p-2">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-semibold text-ink">
                                  {idx + 1}. {fmtLabel(c.cause)}
                                </span>
                                <StatusPill tone={c.confidence === "high" ? "good" : c.confidence === "medium" ? "warn" : "neutral"} mono>
                                  {c.confidence}
                                </StatusPill>
                              </div>
                              <div className="mt-1 text-[11px] text-ink-2">
                                Next discriminating check: <code className="font-mono text-ink">{c.nextCheck}</code>
                              </div>
                              <div className="mt-0.5 flex flex-wrap gap-3 font-mono text-[10px] text-muted">
                                <span>evidence: [{c.supportingIds.join(", ") || "none"}]</span>
                                {c.contraryId != null && <span>contrary: #{c.contraryId}</span>}
                              </div>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="text-[11px] text-muted">
                          No ranked candidates met corroboration rules at open (`unknown` abstention).
                        </p>
                      )}
                    </>
                  ) : (
                    <p className="text-[11px] text-muted">No opening diagnosis attached to this incident.</p>
                  )}

                  <div className="border-t border-rule pt-2 text-[11px] text-muted">
                    Nearby events: {activeIncident.nearbyEventIds.length ? activeIncident.nearbyEventIds.map((id) => `#${id}`).join(", ") : "none"}
                    {transitions.length > 0 && (
                      <span className="ml-3">
                        Recent transitions:{" "}
                        {transitions
                          .filter((t) => t.id === activeIncident.id)
                          .slice(0, 3)
                          .map((t) => `${t.change} (${fmtMs(t.ageMs + incElapsed)} ago)`)
                          .join(" · ") || "none"}
                      </span>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </InspectorSheet>
  );
}
