import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Cable, Check, Pencil, RotateCcw, ShieldCheck } from "lucide-react";
import { StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { controlAntennaAlign, saveSystemSettings } from "@/lib/api";
import { fmtSigned, NO_DATA } from "@/lib/format";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import type { AntennaAlignState, DaemonSettings } from "@/types/cellcore";

const STORAGE_KEY = "cellcore-antenna-labels";

const DEFAULT_PORTS = [
  { port: "ANT0", role: "PRX", defaultLabel: "ANT0 (PRX) · Primary" },
  { port: "ANT1", role: "DRX", defaultLabel: "ANT1 (DRX) · Diversity" },
  { port: "ANT2", role: "MIMO2", defaultLabel: "ANT2 (MIMO2) · Secondary" },
  { port: "ANT3", role: "MIMO3", defaultLabel: "ANT3 (MIMO3) · Aux" },
] as const;

function loadLocalLabels(): string[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_PORTS.map((p) => p.defaultLabel);
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed) && parsed.length === 4) {
      return DEFAULT_PORTS.map((p, i) => {
        const v = typeof parsed[i] === "string" ? parsed[i].trim() : "";
        return v || p.defaultLabel;
      });
    }
  } catch {
    // ignore localStorage errors
  }
  return DEFAULT_PORTS.map((p) => p.defaultLabel);
}

function rsrpBarPct(v: number | null): number {
  if (v == null || !Number.isFinite(v)) return 0;
  return Math.max(4, Math.min(100, ((v + 125) / 55) * 100));
}

function sinrBarPct(v: number | null): number {
  if (v == null || !Number.isFinite(v)) return 0;
  return Math.max(4, Math.min(100, ((v + 10) / 40) * 100));
}

export function AntennaJackMapper({ align }: { align: AntennaAlignState | null }) {
  const modem = useWsStore((s) => s.modem);
  const settings = useWsStore((s) => s.settings);
  const setSettings = useWsStore((s) => s.setSettings);
  const setAntennaAlign = useWsStore((s) => s.setAntennaAlign);
  const [resetting, setResetting] = useState<number | null>(null);

  const [labels, setLabels] = useState<string[]>(() => loadLocalLabels());
  const [draft, setDraft] = useState<string[]>(labels);
  const [editing, setEditing] = useState(false);
  const [saving, setSaving] = useState(false);

  // Sync from daemon settings when available and non-empty
  useEffect(() => {
    const remote = settings?.antennaLabels;
    if (!Array.isArray(remote) || remote.length !== 4) return;
    if (!remote.some((s) => typeof s === "string" && s.trim().length > 0)) return;
    const merged = DEFAULT_PORTS.map((p, i) => {
      const r = typeof remote[i] === "string" ? remote[i].trim() : "";
      return r || p.defaultLabel;
    });
    setLabels(merged);
    if (!editing) setDraft(merged);
  }, [settings?.antennaLabels, editing]);

  const rsrp = useMemo<(number | null)[]>(
    () => (align?.rsrp?.length ? align.rsrp : modem?.mimo?.rsrp ?? [null, null, null, null]),
    [align?.rsrp, modem?.mimo?.rsrp]
  );
  const sinr = useMemo<(number | null)[]>(
    () => (align?.sinr?.length ? align.sinr : modem?.mimo?.sinr ?? [null, null, null, null]),
    [align?.sinr, modem?.mimo?.sinr]
  );
  const rsrq = useMemo<(number | null)[]>(
    () => (align?.rsrq?.length ? align.rsrq : modem?.mimo?.rsrq ?? [null, null, null, null]),
    [align?.rsrq, modem?.mimo?.rsrq]
  );

  // Compute max pairwise RSRP & SINR imbalance across active ports (> 8 dB = coax/pigtail fault)
  const fault = useMemo(() => {
    const activeRsrp = rsrp
      .map((v, i) => ({ idx: i, val: v }))
      .filter((x): x is { idx: number; val: number } => x.val != null && Number.isFinite(x.val));
    const activeSinr = sinr
      .map((v, i) => ({ idx: i, val: v }))
      .filter((x): x is { idx: number; val: number } => x.val != null && Number.isFinite(x.val));

    let rsrpDelta = 0;
    let weakRsrpIdx: number | null = null;
    if (activeRsrp.length >= 2) {
      const sorted = [...activeRsrp].sort((a, b) => a.val - b.val);
      rsrpDelta = Math.round((sorted[sorted.length - 1].val - sorted[0].val) * 10) / 10;
      weakRsrpIdx = sorted[0].idx;
    }

    let sinrDelta = 0;
    let weakSinrIdx: number | null = null;
    if (activeSinr.length >= 2) {
      const sorted = [...activeSinr].sort((a, b) => a.val - b.val);
      sinrDelta = Math.round((sorted[sorted.length - 1].val - sorted[0].val) * 10) / 10;
      weakSinrIdx = sorted[0].idx;
    }

    const rsrpFault = rsrpDelta > 8;
    const sinrFault = sinrDelta > 8;
    const hasFault = rsrpFault || sinrFault;
    const weakIdx = rsrpFault ? weakRsrpIdx : sinrFault ? weakSinrIdx : null;
    const primaryMetric = rsrpFault ? "RSRP" : "SINR";
    const maxDelta = rsrpFault ? rsrpDelta : sinrFault ? sinrDelta : Math.max(rsrpDelta, sinrDelta);
    return { known: activeRsrp.length >= 2 || activeSinr.length >= 2, hasFault, rsrpDelta, sinrDelta, maxDelta, weakIdx, primaryMetric };
  }, [rsrp, sinr]);

  async function onResetPeak(chain: number) {
    setResetting(chain);
    try {
      const res = (await controlAntennaAlign({ active: true, resetChain: chain })) as { align?: AntennaAlignState };
      if (res.align) setAntennaAlign(res.align);
      useToastStore.getState().push(`${DEFAULT_PORTS[chain].port} peak reset`, "success");
    } catch (e) {
      useToastStore.getState().push("The peak was not reset", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setResetting(null);
    }
  }

  async function onSaveLabels() {
    const cleaned = DEFAULT_PORTS.map((p, i) => draft[i]?.trim().slice(0, 48) || p.defaultLabel);
    setSaving(true);
    setLabels(cleaned);
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(cleaned));
    } catch {
      // ignore localStorage errors
    }
    try {
      const res = (await saveSystemSettings({ antennaLabels: cleaned })) as { settings?: DaemonSettings };
      if (res?.settings) setSettings(res.settings);
      useToastStore.getState().push("Antenna port labels saved", "success");
    } catch (e) {
      useToastStore
        .getState()
        .push("Labels saved in this browser only", "error", `The gateway did not take them: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSaving(false);
      setEditing(false);
    }
  }

  return (
    <StudioCard
      title="4-Port Antenna JackMapper"
      subtitle="ANT0 (PRX) · ANT1 (DRX) · ANT2 (MIMO2) · ANT3 (MIMO3) coax balance & custom port mapping"
      badge={
        fault.hasFault && fault.weakIdx != null ? (
          <StatusPill tone="bad" dot mono>
            <AlertTriangle className="h-3 w-3" aria-hidden />
            Coax / Pigtail Fault ({fault.maxDelta.toFixed(1)} dB · {DEFAULT_PORTS[fault.weakIdx].port})
          </StatusPill>
        ) : !fault.known ? (
          <StatusPill mono>Balance {NO_DATA}</StatusPill>
        ) : (
          <StatusPill tone="good" dot mono>
            <ShieldCheck className="h-3 w-3" aria-hidden />
            Balanced (Δ {fault.maxDelta.toFixed(1)} dB)
          </StatusPill>
        )
      }
      action={
        editing ? (
          <button
            type="button"
            disabled={saving}
            onClick={() => void onSaveLabels()}
            className="og-btn og-btn-primary og-btn-sm"
          >
            <Check className="h-3.5 w-3.5" aria-hidden />
            {saving ? "Saving…" : "Save Labels"}
          </button>
        ) : (
          <button
            type="button"
            onClick={() => {
              setDraft(labels);
              setEditing(true);
            }}
            className="og-btn og-btn-sm"
          >
            <Pencil className="h-3.5 w-3.5" aria-hidden />
            Edit Labels
          </button>
        )
      }
    >
      {fault.hasFault && fault.weakIdx != null && (
        <div
          role="alert"
          className="mb-3 flex items-start gap-2.5 rounded-xl border border-bad/45 bg-bad-soft px-3 py-2.5 text-xs text-bad-ink"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          <div>
            <strong className="text-ink">
              &gt; 8 dB Coax / Pigtail Fault Warning on {DEFAULT_PORTS[fault.weakIdx].port}:
            </strong>{" "}
            {fault.maxDelta.toFixed(1)} dB {fault.primaryMetric} spread across active RX ports. Weakest jack is{" "}
            <span className="font-mono font-semibold text-ink">
              {DEFAULT_PORTS[fault.weakIdx].port} ({labels[fault.weakIdx]})
            </span>{" "}
            — inspect SMA/N-type connector, MHF4 pigtail seating, and cable continuity.
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        {DEFAULT_PORTS.map((meta, i) => {
          const vRsrp = rsrp[i] ?? null;
          const vSinr = sinr[i] ?? null;
          const vRsrq = rsrq[i] ?? null;
          const vPeak = align?.peakRsrp?.[i] ?? null;
          const vPeakSinr = align?.peakSinr?.[i] ?? null;
          const isWeak = fault.hasFault && fault.weakIdx === i;

          return (
            <div
              key={meta.port}
              className={`space-y-2 rounded-xl border p-3 ${
                isWeak ? "border-bad/50 bg-bad-soft/35" : "border-rule bg-raised/65"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-1.5">
                  <Cable className="h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
                  <span className="font-mono text-xs font-bold text-ink">
                    {meta.port} ({meta.role})
                  </span>
                </div>
                {isWeak ? (
                  <StatusPill tone="bad" mono>
                    Weakest
                  </StatusPill>
                ) : (
                  <span className="tabular font-mono text-[10px] text-muted">
                    RSRQ {vRsrq != null ? `${fmtSigned(vRsrq)} dB` : NO_DATA}
                  </span>
                )}
              </div>

              {editing ? (
                <input
                  aria-label={`${meta.port} custom label`}
                  value={draft[i] ?? ""}
                  onChange={(e) => {
                    const next = [...draft];
                    next[i] = e.target.value;
                    setDraft(next);
                  }}
                  placeholder={meta.defaultLabel}
                  className="og-input text-xs"
                />
              ) : (
                <div className="truncate text-xs font-medium text-ink-2" title={labels[i]}>
                  {labels[i]}
                </div>
              )}

              {/* RSRP Bar */}
              <div className="space-y-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-muted">RSRP</span>
                  <span className="tabular font-semibold text-ink">
                    {vRsrp != null ? `${fmtSigned(vRsrp)} dBm` : NO_DATA}
                    {vPeak != null && <span className="ml-1.5 text-[10px] text-good-ink">pk {fmtSigned(vPeak)}</span>}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-fill">
                  <div
                    className={`h-full rounded-full ${isWeak ? "bg-bad" : "bg-accent"}`}
                    style={{ width: `${rsrpBarPct(vRsrp)}%` }}
                  />
                </div>
              </div>

              {/* SINR Bar */}
              <div className="space-y-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-muted">SINR</span>
                  <span className="tabular font-semibold text-ink">
                    {vSinr != null ? `${fmtSigned(vSinr)} dB` : NO_DATA}
                    {vPeakSinr != null && <span className="ml-1.5 text-[10px] text-good-ink">pk {fmtSigned(vPeakSinr)}</span>}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-fill">
                  <div
                    className="h-full rounded-full bg-good"
                    style={{ width: `${sinrBarPct(vSinr)}%` }}
                  />
                </div>
              </div>
              <button
                type="button"
                disabled={resetting !== null}
                onClick={() => void onResetPeak(i)}
                aria-label={`Reset peak on ${meta.port}`}
                className="og-btn og-btn-sm w-full"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden />
                {resetting === i ? "Resetting…" : "Reset peak"}
              </button>
            </div>
          );
        })}
      </div>
    </StudioCard>
  );
}
