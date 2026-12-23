import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { getUlShaperStatus, saveUlShaperConfig, type QdiscInfo, type UlShaperConfig } from "@/lib/api/dataplane";
import { QueryErrorBanner, SegmentedTabs } from "@/components/ui";
import { MetricTile, ScrollTableWrap, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { formatBinaryBytes, formatBytes, NO_DATA } from "@/lib/format";
import { CheckField, Disclosure, TextField } from "./form";
import { useAction, useDraft } from "./use-form";

type Mode = "off" | "static" | "phy_coupled";
const LIMITS = { staticUlMbps: [1, 2000], minUlMbps: [0.5, 1000], maxUlMbps: [1, 2000], headroomFactor: [0.5, 1], rttInflationMs: [2, 500] } as const;
type NumKey = keyof typeof LIMITS;
const NUM_KEYS = Object.keys(LIMITS) as NumKey[];

const toView = (c: UlShaperConfig) => ({
  mode: c.mode, iface: c.iface ?? "", ecn: c.ecn,
  staticUlMbps: String(c.staticUlMbps), minUlMbps: String(c.minUlMbps), maxUlMbps: String(c.maxUlMbps),
  headroomFactor: String(c.headroomFactor), rttInflationMs: String(c.rttInflationMs),
});

const decimalError = (text: string, k: NumKey) => {
  const n = Number(text.trim());
  return text.trim() && Number.isFinite(n) && n >= LIMITS[k][0] && n <= LIMITS[k][1] ? undefined : `${LIMITS[k][0]} to ${LIMITS[k][1]}`;
};
const mbps = (n: number | null | undefined) => (n != null && n > 0 ? n.toFixed(1) : NO_DATA);

/** Traffic-control handles are two 16-bit numbers, written in hex: "10:1". */
const tcHandle = (h: number) => (h === 0xffffffff ? "root" : h === 0 ? NO_DATA : `${(h >>> 16).toString(16)}:${h & 0xffff ? (h & 0xffff).toString(16) : ""}`);

export function UlShaperCard() {
  const { busy, run } = useAction("Upload queue change failed");
  const q = useQuery({ queryKey: ["dataplane-shaper"], queryFn: getUlShaperStatus, refetchInterval: 10_000 });
  const cfg = q.data?.config;
  const rt = q.data?.runtime;
  const source = useMemo(() => (cfg ? toView(cfg) : null), [cfg]);
  const { value: v, dirty, set, reset } = useDraft(source);
  const invalid = !v || NUM_KEYS.some((k) => decimalError(v[k], k)) || Number(v.minUlMbps) > Number(v.maxUlMbps);

  const save = () => {
    if (!cfg || !v || invalid) return;
    const body: UlShaperConfig = { ...cfg, mode: v.mode, iface: v.iface.trim() || null, ecn: v.ecn };
    for (const k of NUM_KEYS) body[k] = Number(v[k]);
    void run("save", () => saveUlShaperConfig(body), "Upload queue saved", ["dataplane-shaper"], reset);
  };
  const num = (k: NumKey, label: string, hint?: string) =>
    v && <TextField label={label} value={v[k]} onChange={(x) => set({ [k]: x })} error={decimalError(v[k], k)} hint={hint} numeric />;

  return (
    <StudioCard
      title="Upload queue"
      subtitle="Keeps upload below what the radio can carry, so calls and games stay responsive"
      badge={
        <>
          <StatusPill tone={rt?.active ? "good" : "neutral"} dot>{!rt ? NO_DATA : rt.active ? "Shaping" : "Not shaping"}</StatusPill>
          {rt?.backedOff && <StatusPill tone="warn">Slowed down</StatusPill>}
        </>
      }
    >
      <QueryErrorBanner title="Upload queue status unavailable" error={q.error} onRetry={() => void q.refetch()} className="mb-3" />
      <div className="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <MetricTile label="Limit now" value={rt?.active ? mbps(rt.appliedUlMbps) : NO_DATA} unit="Mbps" hint={rt?.iface ?? undefined} />
        <MetricTile label="Target" value={mbps(rt?.targetUlMbps)} unit="Mbps" />
        <MetricTile label="Radio limit" value={mbps(rt?.lastPhyCeilingMbps)} unit="Mbps" />
        <MetricTile label="Added delay" value={rt?.lastRttInflationMs != null ? rt.lastRttInflationMs.toFixed(1) : NO_DATA} unit={rt?.lastRttInflationMs != null ? "ms" : undefined} hint="Under load" />
      </div>
      {rt?.lastError && <p className="mb-3 break-words rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-xs text-warn-ink">{rt.lastError}</p>}
      {v && (
        <form className="space-y-3 text-xs" onSubmit={(e) => { e.preventDefault(); save(); }}>
          <SegmentedTabs<Mode>
            ariaLabel="Upload queue mode"
            value={v.mode as Mode}
            onChange={(mode) => set({ mode })}
            options={[{ id: "off", label: "Off" }, { id: "static", label: "Fixed limit" }, { id: "phy_coupled", label: "Follow the radio" }]}
          />
          {v.mode === "static" && <div className="max-w-60">{num("staticUlMbps", "Upload limit (Mbps)")}</div>}
          <Disclosure title="Queue details">
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
              {num("minUlMbps", "Never below (Mbps)", "When following the radio")}
              {num("maxUlMbps", "Never above (Mbps)", Number(v.minUlMbps) > Number(v.maxUlMbps) ? "Must be at least the lower limit" : "When following the radio")}
              {num("headroomFactor", "Share of the radio limit", "0.85 is 85%")}
              {num("rttInflationMs", "Slow down at added delay (ms)")}
              <TextField label="Interface" value={v.iface} onChange={(iface) => set({ iface })} placeholder="Automatic" hint="Empty picks the cellular one" />
            </div>
            <CheckField
              label="Mark packets instead of dropping them (ECN)"
              hint={rt?.backend === "cake" ? "The queue in use (cake) always marks, whatever is chosen here" : undefined}
              checked={v.ecn} onChange={(ecn) => set({ ecn })} />
          </Disclosure>
          <div className="flex justify-end gap-1.5">
            {dirty && <button type="button" disabled={busy != null} onClick={reset} className="og-btn og-btn-ghost og-btn-sm">Discard</button>}
            <button type="submit" disabled={busy != null || !dirty || invalid} className="og-btn og-btn-primary og-btn-sm">{busy ? "Saving…" : "Save upload queue"}</button>
          </div>
        </form>
      )}
      {rt && (
        <div className="mt-3">
          <Disclosure title="Kernel queues" note={`${rt.qdiscs.length}`}>
            {rt.qdiscs.length === 0 ? <p className="text-xs text-muted">No queue is installed.</p> : <QdiscTable rows={rt.qdiscs} />}
          </Disclosure>
        </div>
      )}
    </StudioCard>
  );
}

function QdiscTable({ rows }: { rows: QdiscInfo[] }) {
  return (
    <ScrollTableWrap label="Kernel queues">
      <table className="w-full text-left text-xs">
        <thead className="border-b border-rule bg-fill/60 text-muted">
          <tr>{["Kind", "Handle", "Parent", "Sent", "Packets", "Dropped", "Over limit", "Waiting"].map((h) => <th key={h} scope="col" className="whitespace-nowrap px-2.5 py-1.5 font-medium">{h}</th>)}</tr>
        </thead>
        <tbody className="tabular divide-y divide-rule font-mono text-ink">
          {rows.map((r) => (
            <tr key={`${r.ifindex}-${r.handle}-${r.parent}`}>
              {[r.kind, tcHandle(r.handle), tcHandle(r.parent), formatBytes(r.bytes), r.packets.toLocaleString("en-US"), r.drops.toLocaleString("en-US"), r.overlimits.toLocaleString("en-US"), `${r.qlen} (${formatBinaryBytes(r.backlog)})`].map((c, i) => (
                <td key={i} className="whitespace-nowrap px-2.5 py-1.5">{c}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollTableWrap>
  );
}
