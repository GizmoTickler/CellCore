import { useEffect, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Check, Layers, Plus, Save, Trash2 } from "lucide-react";
import {
  deletePdnSlice, getClatStatus, getPdnSlices, getUlShaperStatus, replacePdnSlices,
  saveClatConfig, saveUlShaperConfig, upsertPdnSlice,
  type ClatConfig, type PdnSliceConfig, type UlShaperConfig,
} from "@/lib/api/dataplane";
import { QueryErrorBanner } from "@/components/ui";
import { MetricTile, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { NO_DATA } from "@/lib/format";
import { useToastStore } from "@/stores/toast-store";

const DEFAULT_SLICE: PdnSliceConfig = {
  id: "", name: "", enabled: true, profileIndex: 2, ipFamily: "ipv4v6",
  muxId: 2, vlanId: 100, parentIface: "eth0", forwardingMode: "nat", ipptMac: null, subnetCidr: null,
};

const formatBackend = (b?: string) => (b === "tbf_fq_codel" ? "tbf+fq_codel" : b === "cake" ? "cake" : "inactive");

const bearerTone = (state?: string, enabled?: boolean): "good" | "accent" | "warn" | "bad" | "neutral" => {
  switch (state) {
    case "connected":
      return "good";
    case "connecting":
      return "accent";
    case "no_sim_or_rf":
      return "warn";
    case "error":
      return "bad";
    case "disabled":
      return "neutral";
    default:
      return enabled ? "warn" : "neutral";
  }
};

export function EdgeShaperClatPanel() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [busy, setBusy] = useState<string | null>(null);

  const shaperQ = useQuery({ queryKey: ["dataplane-shaper"], queryFn: getUlShaperStatus, refetchInterval: 10_000 });
  const clatQ = useQuery({ queryKey: ["dataplane-clat"], queryFn: getClatStatus, refetchInterval: 10_000 });
  const slicesQ = useQuery({ queryKey: ["dataplane-slices"], queryFn: getPdnSlices });

  const [shaper, setShaper] = useState<UlShaperConfig>({
    mode: "off", iface: null, staticUlMbps: 50, minUlMbps: 5, maxUlMbps: 150,
    headroomFactor: 0.85, rttInflationMs: 18, ecn: true,
  });
  const [clat, setClat] = useState<ClatConfig>({ mode: "off", iface: "clat0", fallbackNat64Prefix: "64:ff9b::/96" });
  const [draft, setDraft] = useState<PdnSliceConfig>(DEFAULT_SLICE);
  const [editingSlice, setEditingSlice] = useState(false);
  const [armedSlice, setArmedSlice] = useState<string | null>(null);

  useEffect(() => { if (shaperQ.data?.config) setShaper(shaperQ.data.config); }, [shaperQ.data?.config]);
  useEffect(() => { if (clatQ.data?.config) setClat(clatQ.data.config); }, [clatQ.data?.config]);

  const run = async (key: string, fn: () => Promise<unknown>, okMsg: string, keys: string[][], onDone?: () => void) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      onDone?.();
      for (const k of keys) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      push("Update failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const shaperRt = shaperQ.data?.runtime;
  const clatRt = clatQ.data?.runtime;
  const slices = slicesQ.data?.config.slices ?? [];
  const sliceRtMap = new Map((slicesQ.data?.runtime ?? []).map((r) => [r.id, r]));

  const onSaveShaper = (e: FormEvent) => {
    e.preventDefault();
    void run(
      "shaper",
      () => saveUlShaperConfig({ ...shaper, iface: shaper.iface?.trim() ? shaper.iface.trim() : null }),
      "UL smart queue configuration saved",
      [["dataplane-shaper"]]
    );
  };

  const onSaveClat = (e: FormEvent) => {
    e.preventDefault();
    void run(
      "clat",
      () => saveClatConfig({ mode: clat.mode, iface: clat.iface.trim() || "clat0", fallbackNat64Prefix: clat.fallbackNat64Prefix.trim() || "64:ff9b::/96" }),
      "464XLAT CLAT configuration saved",
      [["dataplane-clat"]]
    );
  };

  const onUpsertSlice = (e: FormEvent) => {
    e.preventDefault();
    const id = draft.id.trim().toLowerCase();
    if (!id) return;
    const payload: PdnSliceConfig = {
      ...draft,
      id,
      name: draft.name.trim() || id,
      ipptMac: draft.forwardingMode === "ippt" && draft.ipptMac?.trim() ? draft.ipptMac.trim() : null,
      subnetCidr: draft.forwardingMode === "nat" && draft.subnetCidr?.trim() ? draft.subnetCidr.trim() : null,
    };
    void run(
      "upsert-slice",
      () => upsertPdnSlice(id, payload),
      editingSlice ? `Slice ${id} updated` : `Slice ${id} added`,
      [["dataplane-slices"]],
      () => { setDraft(DEFAULT_SLICE); setEditingSlice(false); }
    );
  };

  const replaceAll = (next: PdnSliceConfig[], msg: string) =>
    void run("replace-slices", () => replacePdnSlices({ slices: next }), msg, [["dataplane-slices"]]);

  const moveSlice = (idx: number, delta: -1 | 1) => {
    const target = idx + delta;
    if (target < 0 || target >= slices.length) return;
    const next = [...slices];
    const [item] = next.splice(idx, 1);
    next.splice(target, 0, item);
    replaceAll(next, "Slice priority order saved");
  };

  return (
    <div className="space-y-4">
      <QueryErrorBanner
        title="Edge QoS / CLAT / Slicing status unavailable"
        error={shaperQ.error ?? clatQ.error ?? slicesQ.error}
        onRetry={() => { void shaperQ.refetch(); void clatQ.refetch(); void slicesQ.refetch(); }}
      />

      <StudioCard
        title="PHY-Coupled UL Smart Queue"
        subtitle="Zero-subprocess AF_NETLINK qdisc (CAKE or TBF + fq_codel) paced to live 5G UL PHY ceiling"
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <StatusPill tone={shaperRt?.active ? "good" : "neutral"} dot mono>{formatBackend(shaperRt?.backend)}</StatusPill>
            <StatusPill tone={shaperRt?.backedOff ? "warn" : shaperRt?.active ? "accent" : "neutral"} mono>
              {shaperRt?.active ? `${shaperRt.appliedUlMbps.toFixed(1)} Mbps` : "unshaped"}
            </StatusPill>
            {shaperRt?.lastPreCongestionSignal && shaperRt.lastPreCongestionSignal !== "none" && (
              <StatusPill tone="warn" mono>{shaperRt.lastPreCongestionSignal}</StatusPill>
            )}
          </div>
        }
      >
        <div className="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="Applied UL" value={shaperRt?.active ? shaperRt.appliedUlMbps.toFixed(1) : NO_DATA} unit="Mbps" tone={shaperRt?.active ? "good" : "neutral"} />
          <MetricTile label="Target UL" value={shaperRt?.targetUlMbps ? shaperRt.targetUlMbps.toFixed(1) : NO_DATA} unit="Mbps" />
          <MetricTile label="UL PHY Ceiling" value={shaperRt?.lastPhyCeilingMbps ? shaperRt.lastPhyCeilingMbps.toFixed(1) : NO_DATA} unit="Mbps" hint={shaperRt?.iface ?? "auto WAN"} />
          <MetricTile label="Pre-Congestion" value={shaperRt?.lastPreCongestionSignal || "none"} hint={shaperRt?.backedOff ? "0.82x backoff active" : "Nominal"} tone={shaperRt?.backedOff ? "warn" : "neutral"} mono />
        </div>
        {shaperRt?.lastError && (
          <div className="mb-3 rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-xs text-warn-ink">{shaperRt.lastError}</div>
        )}
        <form onSubmit={onSaveShaper} className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="UL Shaper Mode">
            {([["off", "Off"], ["static", "Static Cap"], ["phy_coupled", "PHY-Coupled"]] as const).map(([m, lbl]) => (
              <button key={m} type="button" aria-pressed={shaper.mode === m} onClick={() => setShaper({ ...shaper, mode: m })} className={`og-btn og-btn-sm ${shaper.mode === m ? "og-btn-primary" : ""}`}>
                {lbl}
              </button>
            ))}
          </div>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
            <div className="space-y-1">
              <label htmlFor="shaper-static" className="block text-muted">Static UL (Mbps)</label>
              <input id="shaper-static" type="number" step="0.5" min="1" max="2000" value={shaper.staticUlMbps} onChange={(e) => setShaper({ ...shaper, staticUlMbps: Number(e.target.value) })} className="og-input font-mono tabular" />
            </div>
            <div className="space-y-1">
              <label htmlFor="shaper-min" className="block text-muted">Min UL (Mbps)</label>
              <input id="shaper-min" type="number" step="0.5" min="0.5" max="1000" value={shaper.minUlMbps} onChange={(e) => setShaper({ ...shaper, minUlMbps: Number(e.target.value) })} className="og-input font-mono tabular" />
            </div>
            <div className="space-y-1">
              <label htmlFor="shaper-max" className="block text-muted">Max UL (Mbps)</label>
              <input id="shaper-max" type="number" step="1" min="1" max="2000" value={shaper.maxUlMbps} onChange={(e) => setShaper({ ...shaper, maxUlMbps: Number(e.target.value) })} className="og-input font-mono tabular" />
            </div>
            <div className="space-y-1">
              <label htmlFor="shaper-headroom" className="block text-muted">Headroom (0.50–1.00)</label>
              <input id="shaper-headroom" type="number" step="0.01" min="0.5" max="1" value={shaper.headroomFactor} onChange={(e) => setShaper({ ...shaper, headroomFactor: Number(e.target.value) })} className="og-input font-mono tabular" />
            </div>
            <div className="space-y-1">
              <label htmlFor="shaper-rtt" className="block text-muted">RTT Inflation (ms)</label>
              <input id="shaper-rtt" type="number" step="1" min="1" max="500" value={shaper.rttInflationMs} onChange={(e) => setShaper({ ...shaper, rttInflationMs: Number(e.target.value) })} className="og-input font-mono tabular" />
            </div>
            <div className="space-y-1">
              <label htmlFor="shaper-iface" className="block text-muted">WAN Iface (opt)</label>
              <input id="shaper-iface" type="text" value={shaper.iface ?? ""} onChange={(e) => setShaper({ ...shaper, iface: e.target.value })} placeholder="auto" maxLength={32} className="og-input font-mono" />
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <label htmlFor="shaper-ecn" className="flex items-center gap-2 text-ink">
              <input id="shaper-ecn" type="checkbox" checked={shaper.ecn} onChange={(e) => setShaper({ ...shaper, ecn: e.target.checked })} />
              Enable ECN marking (fq_codel / CAKE)
            </label>
            <button type="submit" disabled={busy != null} className="og-btn og-btn-primary og-btn-sm">
              <Save className="h-3.5 w-3.5" aria-hidden />
              {busy === "shaper" ? "Saving…" : "Save Smart Queue"}
            </button>
          </div>
        </form>
      </StudioCard>

      <StudioCard
        title="464XLAT CLAT (IPv6-Only Carrier Translation)"
        subtitle="Pure-Rust RFC 6877 / RFC 7915 stateless IPv4-in-IPv6 translator over /dev/net/tun"
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <StatusPill tone={clatRt?.active ? "good" : clat.mode !== "off" ? "accent" : "neutral"} dot>
              {clatRt?.active ? "Active" : clat.mode === "off" ? "Off" : "Standby"}
            </StatusPill>
            {clatRt?.mtu != null && <StatusPill tone="neutral" mono>MTU {clatRt.mtu}</StatusPill>}
            <StatusPill tone="neutral" mono>{clatRt?.nat64Source || "none"}</StatusPill>
          </div>
        }
      >
        <div className="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="NAT64 Prefix" value={clatRt?.nat64Prefix ?? NO_DATA} hint={clatRt?.wanIface ?? "No v6 bearer"} mono />
          <MetricTile label="CLAT TUN" value={clatRt?.iface || clat.iface} hint={clatRt?.localV4 ?? "192.0.0.2/29"} mono />
          <MetricTile label="v4 → v6 Pkts" value={(clatRt?.txV4ToV6Packets ?? 0).toLocaleString()} />
          <MetricTile label="v6 → v4 Pkts" value={(clatRt?.rxV6ToV4Packets ?? 0).toLocaleString()} hint={clatRt?.translateErrors ? `${clatRt.translateErrors} errors` : "0 errors"} />
        </div>
        {clatRt?.lastError && (
          <div className="mb-3 rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-xs text-warn-ink">{clatRt.lastError}</div>
        )}
        <form onSubmit={onSaveClat} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <div className="space-y-1">
              <label htmlFor="clat-mode" className="block text-muted">CLAT Mode</label>
              <select id="clat-mode" value={clat.mode} onChange={(e) => setClat({ ...clat, mode: e.target.value })} className="og-input font-mono">
                <option value="off">off (disabled)</option>
                <option value="auto">auto (IPv6-only bearer)</option>
                <option value="forced">forced (always attach)</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="clat-prefix" className="block text-muted">Fallback NAT64 /96 Prefix</label>
              <input id="clat-prefix" value={clat.fallbackNat64Prefix} onChange={(e) => setClat({ ...clat, fallbackNat64Prefix: e.target.value })} placeholder="64:ff9b::/96" className="og-input font-mono" />
            </div>
            <div className="space-y-1">
              <label htmlFor="clat-iface" className="block text-muted">TUN Interface</label>
              <input id="clat-iface" value={clat.iface} onChange={(e) => setClat({ ...clat, iface: e.target.value })} placeholder="clat0" className="og-input font-mono" />
            </div>
          </div>
          <div className="flex justify-end">
            <button type="submit" disabled={busy != null} className="og-btn og-btn-primary og-btn-sm">
              <Save className="h-3.5 w-3.5" aria-hidden />
              {busy === "clat" ? "Saving…" : "Save CLAT"}
            </button>
          </div>
        </form>
      </StudioCard>

      <StudioCard
        title={`Multi-PDN 802.1Q VLAN Slices (${slices.length}/4)`}
        subtitle="Map QMAPv5 mux bearers (mux 2–8) to dedicated 802.1Q VLAN interfaces & policy tables"
        action={
          <button type="button" disabled={busy != null} onClick={() => replaceAll(slices, "All PDN slices reconciled")} className="og-btn og-btn-sm">
            <Layers className="h-3.5 w-3.5" aria-hidden />
            {busy === "replace-slices" ? "Saving…" : "Save All"}
          </button>
        }
      >
        <div className="space-y-3 text-xs">
          {slices.length === 0 ? (
            <div className="rounded-xl border border-rule bg-fill/40 px-3 py-4 text-center text-muted">
              No Multi-PDN VLAN slices configured. Add up to 4 secondary slices below.
            </div>
          ) : (
            <div className="space-y-2">
              {slices.map((sl, idx) => {
                const rt = sliceRtMap.get(sl.id);
                const isArmed = armedSlice === sl.id;
                const bearerLabel = rt?.bearerState ?? (rt?.active ? "connected" : sl.enabled ? "pending" : "disabled");
                const sliceIps = [rt?.ipv4, rt?.ipv6].filter(Boolean).join(" · ");
                return (
                  <div key={sl.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-raised/60 p-2.5">
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-ink">{sl.name}</span>
                        <StatusPill tone={bearerTone(rt?.bearerState, sl.enabled)} dot mono>
                          {bearerLabel}
                        </StatusPill>
                        <StatusPill tone={rt?.vlanUp ? "accent" : "neutral"} mono>
                          VLAN {sl.vlanId}{rt ? (rt.vlanUp ? " up" : " down") : ""}
                        </StatusPill>
                        <StatusPill tone="neutral" mono>{sl.forwardingMode}</StatusPill>
                      </div>
                      <div className="font-mono text-[11px] text-muted">
                        id:{sl.id} · {sl.parentIface}.{sl.vlanId} · mux {sl.muxId} · profile #{sl.profileIndex} · {sl.ipFamily}{rt ? ` · table ${rt.routeTable}` : ""}
                      </div>
                      {sliceIps && <div className="font-mono text-[11px] text-ink-2">{sliceIps}</div>}
                      {rt?.lastError && <div className="text-[11px] text-warn-ink">{rt.lastError}</div>}
                    </div>
                    <div className="flex flex-wrap items-center gap-1">
                      <button type="button" disabled={busy != null || idx === 0} onClick={() => moveSlice(idx, -1)} className="og-btn og-btn-ghost og-btn-sm" aria-label={`Move ${sl.name} up`}><ArrowUp className="h-3.5 w-3.5" /></button>
                      <button type="button" disabled={busy != null || idx === slices.length - 1} onClick={() => moveSlice(idx, 1)} className="og-btn og-btn-ghost og-btn-sm" aria-label={`Move ${sl.name} down`}><ArrowDown className="h-3.5 w-3.5" /></button>
                      <button type="button" disabled={busy != null} onClick={() => replaceAll(slices.map((x) => (x.id === sl.id ? { ...x, enabled: !x.enabled } : x)), `Slice ${sl.id} ${sl.enabled ? "disabled" : "enabled"}`)} className="og-btn og-btn-sm">
                        {sl.enabled ? "Disable" : "Enable"}
                      </button>
                      <button type="button" onClick={() => { setDraft(sl); setEditingSlice(true); setArmedSlice(null); }} className="og-btn og-btn-ghost og-btn-sm">Edit</button>
                      {!isArmed ? (
                        <button type="button" disabled={busy != null} onClick={() => setArmedSlice(sl.id)} className="og-btn og-btn-ghost og-btn-sm text-bad-ink" aria-label={`Delete slice ${sl.name}`}><Trash2 className="h-3.5 w-3.5" /></button>
                      ) : (
                        <div className="inline-flex items-center gap-1 rounded-lg border border-bad/40 bg-bad-soft px-1.5 py-0.5">
                          <button type="button" disabled={busy != null} onClick={() => void run(`del-slice-${sl.id}`, () => deletePdnSlice(sl.id), `Slice ${sl.id} deleted`, [["dataplane-slices"]], () => setArmedSlice(null))} className="og-btn og-btn-danger og-btn-sm">Confirm</button>
                          <button type="button" onClick={() => setArmedSlice(null)} className="og-btn og-btn-ghost og-btn-sm">Cancel</button>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          <form onSubmit={onUpsertSlice} className="space-y-2.5 rounded-xl border border-rule bg-fill/40 p-3">
            <div className="font-semibold text-ink">{editingSlice ? `Edit Slice (${draft.id})` : "Add / Update PDN Slice"}</div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              <div className="space-y-1">
                <label htmlFor="sl-id" className="block text-muted">Slug ID</label>
                <input id="sl-id" value={draft.id} disabled={editingSlice} onChange={(e) => setDraft({ ...draft, id: e.target.value })} placeholder="iot" className="og-input font-mono" />
              </div>
              <div className="space-y-1">
                <label htmlFor="sl-name" className="block text-muted">Name</label>
                <input id="sl-name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} placeholder="IoT Slice" className="og-input" />
              </div>
              <div className="space-y-1">
                <label htmlFor="sl-vlan" className="block text-muted">VLAN ID (2–4094)</label>
                <input id="sl-vlan" type="number" min="2" max="4094" value={draft.vlanId} onChange={(e) => setDraft({ ...draft, vlanId: Number(e.target.value) })} className="og-input font-mono tabular" />
              </div>
              <div className="space-y-1">
                <label htmlFor="sl-mux" className="block text-muted">Mux ID (2–8)</label>
                <input id="sl-mux" type="number" min="2" max="8" value={draft.muxId} onChange={(e) => setDraft({ ...draft, muxId: Number(e.target.value) })} className="og-input font-mono tabular" />
              </div>
              <div className="space-y-1">
                <label htmlFor="sl-prof" className="block text-muted">Profile Index (1–24)</label>
                <input id="sl-prof" type="number" min="1" max="24" value={draft.profileIndex} onChange={(e) => setDraft({ ...draft, profileIndex: Number(e.target.value) })} className="og-input font-mono tabular" />
              </div>
              <div className="space-y-1">
                <label htmlFor="sl-family" className="block text-muted">IP Family</label>
                <select id="sl-family" value={draft.ipFamily} onChange={(e) => setDraft({ ...draft, ipFamily: e.target.value })} className="og-input font-mono">
                  <option value="ipv4v6">ipv4v6</option>
                  <option value="ipv4">ipv4</option>
                  <option value="ipv6">ipv6</option>
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="sl-parent" className="block text-muted">Parent Interface</label>
                <select id="sl-parent" value={draft.parentIface} onChange={(e) => setDraft({ ...draft, parentIface: e.target.value })} className="og-input font-mono">
                  <option value="eth0">eth0</option>
                  <option value="br-lan">br-lan</option>
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="sl-fwd" className="block text-muted">Forwarding</label>
                <select id="sl-fwd" value={draft.forwardingMode} onChange={(e) => setDraft({ ...draft, forwardingMode: e.target.value })} className="og-input font-mono">
                  <option value="nat">nat</option>
                  <option value="ippt">ippt</option>
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="sl-extra" className="block text-muted">{draft.forwardingMode === "ippt" ? "IPPT MAC (opt)" : "Subnet CIDR (opt)"}</label>
                <input
                  id="sl-extra"
                  value={draft.forwardingMode === "ippt" ? (draft.ipptMac ?? "") : (draft.subnetCidr ?? "")}
                  onChange={(e) => setDraft(draft.forwardingMode === "ippt" ? { ...draft, ipptMac: e.target.value } : { ...draft, subnetCidr: e.target.value })}
                  placeholder={draft.forwardingMode === "ippt" ? "aa:bb:cc:dd:ee:ff" : "10.200.10.1/24"}
                  className="og-input font-mono"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <label htmlFor="sl-enabled" className="flex items-center gap-2 text-ink">
                <input id="sl-enabled" type="checkbox" checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />
                Slice enabled
              </label>
              <div className="flex items-center gap-1.5">
                {editingSlice && (
                  <button type="button" onClick={() => { setDraft(DEFAULT_SLICE); setEditingSlice(false); }} className="og-btn og-btn-ghost og-btn-sm">Cancel Edit</button>
                )}
                <button type="submit" disabled={busy != null || !draft.id.trim()} className="og-btn og-btn-primary og-btn-sm">
                  {editingSlice ? <Check className="h-3.5 w-3.5" aria-hidden /> : <Plus className="h-3.5 w-3.5" aria-hidden />}
                  {editingSlice ? "Update Slice" : "Add Slice"}
                </button>
              </div>
            </div>
          </form>
        </div>
      </StudioCard>
    </div>
  );
}
