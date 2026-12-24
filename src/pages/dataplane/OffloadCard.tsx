import { ArrowRight } from "lucide-react";
import { saveDataplaneConfig } from "@/lib/api";
import type { PhyCapacitySnapshot } from "@/lib/api/dataplane";
import { NO_DATA } from "@/lib/format";
import { MetricTile, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import type { NetworkLanView } from "@/types/cellcore";
import { answerNotes, useAction } from "./use-form";

type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const str = (v: unknown, fb = NO_DATA): string => (typeof v === "string" && v.trim() ? v : fb);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

export function OffloadCard({ config, snapshot, lan, phy }: { config: Rec; snapshot: Rec; lan: NetworkLanView | undefined; phy: PhyCapacitySnapshot | undefined }) {
  const { busy, run } = useAction("Offload change failed");
  const dpCfg = config;
  const dpSnap = snapshot;
  const kernel = rec(dpSnap.kernel);
  const ipa = rec(kernel.ipaOffload);
  const qrtr = rec(dpSnap.qrtr);
  const known = Object.keys(dpCfg).length > 0;
  const ipaActive = Boolean(kernel.ipaDevPresent && kernel.ipacmRunning);
  const ipaState = str(ipa.ipaState ?? phy?.ipaState, "");
  const sfeEnabled = Boolean(dpCfg.sfeFastpath);
  const sfeLoaded = Boolean(dpSnap.sfeLoaded);
  const hwMode = str(ipa.hwOffloadMode ?? phy?.hwOffloadMode, ipaActive ? "ipav5" : sfeLoaded ? "sfe" : "software");
  const ipaTone = ipaState === "ipa_active" ? "good" : ipaState === "ipa_dma_ready" || ipaState === "sw_flowtable" ? "accent" : "warn";
  const ethSpeeds = lan?.ethSupportedSpeeds ?? [];
  const ethLabel = ethSpeeds.includes("10000") ? "10GbE" : ethSpeeds.includes("5000") ? "5GbE" : ethSpeeds.includes("2500") ? "2.5GbE" : "LAN";
  const consRing = num(ipa.ipaEthConsRingUtil);
  const prodRing = num(ipa.ipaEthProdRingUtil);
  const hwStatsPkts = num(ipa.hwStatsPackets);
  const ipaHwTxPkts = num(ipa.ipaHwTxPackets);
  const offloadPct = num(ipa.ethHardwareOffloadPct ?? phy?.hwOffloadPct);
  const kernelTuning = str(dpCfg.kernelTuning, "default");

  return (
    <StudioCard
      title="Hardware Offload Pipeline"
      subtitle="How packets move between the modem and the Ethernet port"
      badge={
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusPill tone={hwMode === "ipav5" ? "good" : hwMode === "sfe" ? "accent" : "warn"} dot mono>{known ? hwMode : NO_DATA}</StatusPill>
          {ipaState && <StatusPill tone={ipaTone} mono>{ipaState}</StatusPill>}
        </div>
      }
    >
      <div className="mb-3 flex flex-wrap items-center gap-1.5 rounded-xl border border-rule bg-fill/60 p-2.5 text-xs">
        <StatusPill tone={qrtr.available ? "good" : "warn"} mono>Modem link</StatusPill>
        <ArrowRight className="h-3.5 w-3.5 text-muted" aria-hidden />
        <StatusPill tone="accent" mono>{str(dpCfg.iface)}</StatusPill>
        <ArrowRight className="h-3.5 w-3.5 text-muted" aria-hidden />
        <StatusPill tone={ipaActive ? "good" : sfeLoaded ? "accent" : "warn"} mono>
          {!known ? NO_DATA : ipaActive ? `Hardware (IPA${ipa.hwType ? ` v${str(ipa.hwType)}` : ""})` : sfeLoaded ? "Software fast path" : "CPU"}
        </StatusPill>
        <ArrowRight className="h-3.5 w-3.5 text-muted" aria-hidden />
        <StatusPill tone="neutral" mono>{ethLabel === "LAN" ? "Ethernet" : `Ethernet ${ethLabel}`}</StatusPill>
      </div>

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <MetricTile label="Consumer ring" value={consRing != null ? consRing.toLocaleString() : NO_DATA} hint="Ethernet DMA use" />
        <MetricTile label="Producer ring" value={prodRing != null ? prodRing.toLocaleString() : NO_DATA} hint="Ethernet DMA use" />
        <MetricTile
          label="Offloaded packets"
          value={hwStatsPkts != null ? hwStatsPkts.toLocaleString() : NO_DATA}
          hint={offloadPct != null ? `${Math.round(offloadPct)}% of cellular traffic` : "LAN traffic in hardware"}
          tone={ipaState === "ipa_active" ? "good" : "neutral"}
        />
        <MetricTile
          label="Sent by the processor"
          value={ipaHwTxPkts != null ? ipaHwTxPkts.toLocaleString() : NO_DATA}
          hint={ipa.activeClients != null ? `${Number(ipa.activeClients)} clients` : "Packets"}
        />
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 border-t border-rule pt-3 sm:grid-cols-2">
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-raised/60 p-3 text-xs">
          <div>
            <div className="font-semibold text-ink">Network buffers</div>
            <div className="text-muted">
              TCP <span className="font-mono">{str(kernel.tcpCongestionControl)}</span>, queue <span className="font-mono">{str(kernel.defaultQdisc)}</span>
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            {(["default", "high-throughput"] as const).map((prof) => (
              <button
                key={prof}
                type="button"
                disabled={busy != null || !known}
                aria-pressed={known && kernelTuning === prof}
                onClick={() => void run("tuning", () => saveDataplaneConfig({ kernelTuning: prof }), `Network buffers set to ${prof === "default" ? "default" : "high throughput"}`, ["dataplane-status"])}
                className={`og-btn og-btn-sm ${known && kernelTuning === prof ? "og-btn-primary" : ""}`}
              >
                {prof === "default" ? "Default" : "High throughput"}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-raised/60 p-3 text-xs">
          <div className="min-w-0">
            <div className="flex items-center gap-1.5 font-semibold text-ink">
              <span>Software fast path (SFE)</span>
              <StatusPill tone={sfeLoaded && ipaActive ? "warn" : sfeLoaded ? "accent" : "neutral"}>
                {!known ? NO_DATA : sfeLoaded ? "Loaded" : "Not loaded"}
              </StatusPill>
            </div>
            <div className="mt-0.5 text-muted">
              {ipaActive
                ? "Hardware offload is active, so this path is not used for offloaded traffic."
                : "Speeds up routed traffic when hardware offload is not active."}
            </div>
          </div>
          <button
            type="button"
            disabled={busy != null || !known}
            onClick={() =>
              void run("sfe", () => saveDataplaneConfig({ sfeFastpath: !sfeEnabled }), (res) => {
                const snap = res.snapshot as { sfeLoaded?: boolean } | undefined;
                if (!sfeEnabled && snap?.sfeLoaded === false) {
                  const why = answerNotes(snap, "warnings").find((w) => w.startsWith("SFE"));
                  return { title: "Software fast path did not start", detail: why, tone: "error" };
                }
                return { title: `Software fast path turned ${sfeEnabled ? "off" : "on"}` };
              }, ["dataplane-status"])
            }
            className="og-btn og-btn-sm shrink-0"
          >
            {sfeEnabled ? "Turn off" : "Turn on"}
          </button>
        </div>
      </div>
    </StudioCard>
  );
}
