import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { MetricTile, StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import type { PhyCapacitySnapshot } from "@/lib/api";
import { formatBitrate, NO_DATA } from "@/lib/format";
import type { LinkVerdict, VerdictTone } from "@/lib/link-verdict";
import {
  parseDirectionalRate,
  parseShadowPolicy,
  type AssuranceRouterResponse,
  type DirectionalRate,
  type ShadowPolicyStatus,
} from "@/types/obs";

interface Props {
  verdict: LinkVerdict;
  phy: PhyCapacitySnapshot | null;
  shaperRuntime: unknown;
  routerAssurance: AssuranceRouterResponse | null;
  openIncidentsCount: number;
  onOpenInspector: () => void;
}

const pillTone = (t: VerdictTone): PillTone => (t === "muted" ? "neutral" : t);

function formatTtlMs(ms: number | null | undefined): string {
  if (ms == null) return NO_DATA;
  if (ms <= 0) return "Expired";
  const s = Math.ceil(ms / 1000);
  return s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
}

function formatCode(code: string | null | undefined): string {
  if (!code) return NO_DATA;
  return code.replace(/_/g, " ");
}

function DirectionalRateBox({ label, rate }: { label: string; rate: DirectionalRate | null }) {
  const delivered = rate?.deliveredBps != null ? formatBitrate(rate.deliveredBps) : NO_DATA;
  const sustainable = rate?.sustainableBps != null ? formatBitrate(rate.sustainableBps) : "Unqualified (—)";
  const range =
    rate?.sustainableRangeBps != null
      ? `${formatBitrate(rate.sustainableRangeBps[0])} – ${formatBitrate(rate.sustainableRangeBps[1])}`
      : null;
  return (
    <div className="rounded-xl border border-rule bg-raised/70 p-3 text-xs">
      <div className="flex items-center justify-between gap-2">
        <span className="font-semibold text-ink">{label}</span>
        <StatusPill tone={rate?.confidence === "high" ? "good" : rate?.confidence === "medium" ? "accent" : "neutral"} mono>
          {rate ? `${rate.confidence} conf · ${rate.qualifiedSamples} samples` : "no rate sample"}
        </StatusPill>
      </div>
      <div className="mt-2 grid grid-cols-2 gap-2">
        <div>
          <div className="text-[10px] uppercase tracking-wider text-muted">Delivered Counter</div>
          <div className="tabular font-mono text-sm font-semibold text-ink">{delivered}</div>
          <div className="text-[10px] text-muted">
            {rate?.basis ? formatCode(rate.basis) : "unavailable"}
            {rate?.ageMs != null ? ` · ${Math.round(rate.ageMs / 1000)}s old` : ""}
          </div>
        </div>
        <div>
          <div className="text-[10px] uppercase tracking-wider text-muted">Sustainable Throughput</div>
          <div className="tabular font-mono text-sm font-semibold text-ink">{sustainable}</div>
          <div className="text-[10px] text-muted">{range ?? "Separate from PHY ceiling"}</div>
        </div>
      </div>
    </div>
  );
}

export function ServiceAssuranceCard({
  verdict,
  phy,
  shaperRuntime,
  routerAssurance,
  openIncidentsCount,
  onOpenInspector,
}: Props) {
  const [tick, setTick] = useState(() => Date.now());
  const hasTtl = verdict.gateway.expiresInMs != null || verdict.downstream.expiresInMs != null;

  useEffect(() => {
    if (!hasTtl) return;
    const id = window.setInterval(() => setTick(Date.now()), 1_000);
    return () => window.clearInterval(id);
  }, [hasTtl]);

  // `tick` forces re-evaluation of parent-provided verdict TTLs while card is mounted
  void tick;

  const phyObj = phy as (PhyCapacitySnapshot & { downlinkRate?: unknown; uplinkRate?: unknown }) | null;
  const dlRate = parseDirectionalRate(phyObj?.downlinkRate);
  const ulRate = parseDirectionalRate(phyObj?.uplinkRate);
  const rtObj = shaperRuntime && typeof shaperRuntime === "object" ? (shaperRuntime as Record<string, unknown>) : null;
  const shadow: ShadowPolicyStatus | null = parseShadowPolicy(rtObj?.shadowPolicy);

  return (
    <StudioCard
      title="Service Assurance, Capacity & Shadow Policy"
      subtitle="Management, gateway, and upstream router paths evaluated separately; shadow shaping never writes autonomously"
      badge={
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusPill tone={pillTone(verdict.tone)} dot data-testid="assurance-card-verdict">
            {verdict.headline}
          </StatusPill>
          {verdict.evidenceMode === "v6_limited" && (
            <StatusPill tone="warn" mono data-testid="assurance-limited-badge">
              v6 limited evidence
            </StatusPill>
          )}
        </div>
      }
      action={
        <button type="button" onClick={onOpenInspector} className="og-btn og-btn-sm" data-testid="open-assurance-inspector">
          <ShieldCheck className="h-3.5 w-3.5 text-accent" aria-hidden />
          {openIncidentsCount > 0 ? `Timeline (${openIncidentsCount} open)` : "Inspect Timeline"}
        </button>
      }
    >
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3" data-testid="assurance-layer-grid">
        <MetricTile
          label="Management Console"
          value={verdict.management.label}
          tone={pillTone(verdict.management.tone)}
          hint={verdict.management.detail}
        />
        <MetricTile
          label="Gateway Cellular"
          value={verdict.gateway.label}
          tone={pillTone(verdict.gateway.tone)}
          hint={
            verdict.gateway.expiresInMs != null
              ? `TTL ${formatTtlMs(verdict.gateway.expiresInMs)} · v4:${verdict.gateway.v4Verdict ?? "—"} v6:${verdict.gateway.v6Verdict ?? "—"}`
              : verdict.gateway.detail
          }
        />
        <MetricTile
          label="Downstream Router"
          value={verdict.downstream.label}
          tone={pillTone(verdict.downstream.tone)}
          hint={
            routerAssurance
              ? `Owner: ${routerAssurance.shapingOwner} · ${routerAssurance.reporterBound ? "reporter bound" : "no reporter"}`
              : verdict.downstream.detail
          }
        />
      </div>

      <div className="mt-3 grid grid-cols-1 gap-2.5 lg:grid-cols-2">
        <DirectionalRateBox label="Downlink Delivered vs. Sustainable" rate={dlRate} />
        <DirectionalRateBox label="Uplink Delivered vs. Sustainable" rate={ulRate} />
      </div>

      <div className="mt-3 rounded-xl border border-rule bg-raised/70 p-3 text-xs" data-testid="shadow-policy-box">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-ink">Shadow Shaping Policy</span>
            <StatusPill tone={shadow?.wouldRecommend ? "accent" : "neutral"} dot mono>
              {shadow ? shadow.effectiveMode.toUpperCase() : "OBSERVE"}
            </StatusPill>
            <StatusPill tone="good" mono>
              {shadow?.allowedToWrite ? "Assist" : "Read-Only (Zero Writes)"}
            </StatusPill>
          </div>
          {shadow && (
            <span className="tabular font-mono text-[11px] text-muted">
              rev {shadow.policyRevision} · {formatTtlMs(shadow.expiresInMs)}
            </span>
          )}
        </div>
        {shadow ? (
          <div className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-[11px] text-ink-2">
            <span>
              Owner: <strong className="font-mono text-ink">{shadow.owner}</strong>
              {shadow.routerOwnershipProven ? " (proven)" : ""}
            </span>
            <span>
              Rate:{" "}
              <strong className="tabular font-mono text-ink">
                {shadow.baselineUlMbps.toFixed(1)} → {shadow.proposedUlMbps.toFixed(1)} Mbps
              </strong>
              {shadow.reductionPermille > 0 ? ` (−${(shadow.reductionPermille / 10).toFixed(1)}%)` : ""}
            </span>
            {shadow.denial && (
              <span>
                Status: <strong className="font-mono text-warn-ink">{formatCode(shadow.denial)}</strong>
              </span>
            )}
          </div>
        ) : (
          <p className="mt-1.5 text-[11px] text-muted">
            Shadow policy telemetry unavailable; uplink shaper defaults to read-only observation with zero autonomous writes.
          </p>
        )}
      </div>
    </StudioCard>
  );
}
