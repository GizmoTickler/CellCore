import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Plus, Trash2 } from "lucide-react";
import { deletePdnSlice, getPdnSlices, replacePdnSlices, upsertPdnSlice, type PdnSliceConfig, type PdnSliceRuntime } from "@/lib/api/dataplane";
import { NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import { orNull } from "./EntryRow";
import { CheckField, Rows, SelectField, TextField } from "./form";
import { intIn, rangeError, useAction } from "./use-form";

const REFRESH = ["dataplane-slices"];
const NUMS = { profileIndex: ["Modem data profile (1 to 24)", 1, 24], muxId: ["Mux ID (2 to 8)", 2, 8], vlanId: ["VLAN (2 to 4094)", 2, 4094] } as const;
type NumKey = keyof typeof NUMS;
type Draft = Omit<PdnSliceConfig, NumKey> & Record<NumKey, string>;
const NEW: Draft = { id: "", name: "", enabled: true, profileIndex: "2", ipFamily: "ipv4v6", muxId: "2", vlanId: "100", parentIface: "eth0", forwardingMode: "nat", ipptMac: null, subnetCidr: null };

const BEARER: Record<string, [text: string, tone: PillTone]> = {
  connected: ["Connected", "good"],
  connecting: ["Connecting", "accent"],
  no_sim_or_rf: ["No SIM or signal", "warn"],
  disabled: ["Off", "neutral"],
  error: ["Failed", "bad"],
};

export function PdnSlicesCard() {
  const { busy, run } = useAction("VLAN slice change failed");
  const q = useQuery({ queryKey: ["dataplane-slices"], queryFn: getPdnSlices, refetchInterval: 15_000 });
  const [d, setD] = useState<{ draft: Draft; isNew: boolean } | null>(null);
  const [armed, setArmed] = useState<string | null>(null);
  const slices = q.data?.config.slices ?? [];
  const runtime = new Map((q.data?.runtime ?? []).map((r) => [r.id, r]));
  const blocked = busy != null;

  const replace = (next: PdnSliceConfig[], done: string) => void run("replace", () => replacePdnSlices({ slices: next }), done, REFRESH);
  const move = (from: number, delta: -1 | 1) => {
    const next = [...slices];
    const [item] = next.splice(from, 1);
    next.splice(from + delta, 0, item);
    replace(next, "Slice order saved");
  };

  return (
    <StudioCard
      title="Extra carrier sessions on VLANs"
      subtitle="Up to 4 more carrier sessions, each on its own VLAN"
      action={
        q.data && !d && (
          <button type="button" disabled={slices.length >= 4} onClick={() => setD({ draft: NEW, isNew: true })} className="og-btn og-btn-sm">
            <Plus className="h-3.5 w-3.5" aria-hidden />Add slice
          </button>
        )
      }
    >
      <QueryErrorBanner title="VLAN slices unavailable" error={q.error} onRetry={() => void q.refetch()} className="mb-3" />
      <div className="space-y-2 text-xs">
        {d && (
          <SliceForm
            key={d.draft.id || "new"}
            initial={d.draft}
            isNew={d.isNew}
            takenIds={slices.map((s) => s.id)}
            busy={blocked}
            onCancel={() => setD(null)}
            onSave={(s) => void run("save", () => upsertPdnSlice(s.id, s), "Slice saved", REFRESH, () => setD(null))}
          />
        )}
        {q.data && slices.length === 0 && !d && <p className="rounded-xl border border-rule bg-fill/40 px-3 py-4 text-center text-muted">No extra sessions. Everything uses the main one.</p>}
        {slices.map((sl, i) => {
          const rt = runtime.get(sl.id);
          return (
            <div key={sl.id} className="space-y-2 rounded-xl border border-rule bg-raised/60 p-2.5">
              <SliceHead slice={sl} rt={rt} />
              <Rows
                items={[
                  ["Addresses", [rt?.ipv4, rt?.ipv6].filter(Boolean).length ? <span className="break-all">{[rt?.ipv4, rt?.ipv6].filter(Boolean).join(", ")}</span> : null],
                  ["Forwarding", sl.forwardingMode === "ippt" ? `Passthrough${sl.ipptMac ? ` to ${sl.ipptMac}` : ""}` : `NAT${sl.subnetCidr ? `, ${sl.subnetCidr}` : ""}`],
                  ["Modem side", `${rt?.rmnetIface ?? NO_DATA}, mux ${sl.muxId}, profile ${sl.profileIndex}`],
                  ["LAN side", rt?.vlanIface ?? `${sl.parentIface}.${sl.vlanId}`],
                  ["Routing", rt ? `table ${rt.routeTable}, rule priority ${rt.rulePriority}` : null],
                ]}
              />
              {rt?.lastError && <p className="break-words text-warn-ink">{rt.lastError}</p>}
              <div className="flex flex-wrap items-center justify-end gap-1">
                {armed === sl.id ? (
                  <>
                    <button type="button" onClick={() => setArmed(null)} className="og-btn og-btn-sm">Cancel</button>
                    <button type="button" disabled={blocked} onClick={() => void run("delete", () => deletePdnSlice(sl.id), "Slice deleted", REFRESH, () => setArmed(null))} className="og-btn og-btn-danger og-btn-sm">Delete slice</button>
                  </>
                ) : (
                  <>
                    <button type="button" disabled={blocked || i === 0} onClick={() => move(i, -1)} className="og-btn og-btn-ghost og-btn-sm" aria-label={`Move ${sl.name} up`}><ArrowUp className="h-3.5 w-3.5" aria-hidden /></button>
                    <button type="button" disabled={blocked || i === slices.length - 1} onClick={() => move(i, 1)} className="og-btn og-btn-ghost og-btn-sm" aria-label={`Move ${sl.name} down`}><ArrowDown className="h-3.5 w-3.5" aria-hidden /></button>
                    <button type="button" disabled={blocked} aria-label={`${sl.enabled ? "Turn off" : "Turn on"} ${sl.name}`} onClick={() => replace(slices.map((x) => (x.id === sl.id ? { ...x, enabled: !x.enabled } : x)), sl.enabled ? "Slice turned off" : "Slice turned on")} className="og-btn og-btn-ghost og-btn-sm">{sl.enabled ? "Turn off" : "Turn on"}</button>
                    <button type="button" disabled={blocked} aria-label={`Edit ${sl.name}`} onClick={() => setD({ draft: { ...sl, profileIndex: String(sl.profileIndex), muxId: String(sl.muxId), vlanId: String(sl.vlanId) }, isNew: false })} className="og-btn og-btn-ghost og-btn-sm">Edit</button>
                    <button type="button" disabled={blocked} aria-label={`Delete ${sl.name}`} onClick={() => setArmed(sl.id)} className="og-btn og-btn-ghost og-btn-sm text-bad-ink"><Trash2 className="h-3.5 w-3.5" aria-hidden /></button>
                  </>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </StudioCard>
  );
}

function SliceHead({ slice, rt }: { slice: PdnSliceConfig; rt: PdnSliceRuntime | undefined }) {
  const [text, tone] = BEARER[rt?.bearerState ?? (slice.enabled ? "" : "disabled")] ?? [rt?.bearerState || (rt?.active ? "Active" : NO_DATA), "neutral" as const];
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="font-semibold text-ink">{slice.name}</span>
      <StatusPill tone={tone} dot>{text}</StatusPill>
      <StatusPill tone={rt?.vlanUp ? "good" : "neutral"}>VLAN {slice.vlanId}{rt?.vlanUp == null ? "" : rt.vlanUp ? " up" : " down"}</StatusPill>
    </div>
  );
}

function SliceForm({ initial, isNew, takenIds, busy, onSave, onCancel }: { initial: Draft; isNew: boolean; takenIds: string[]; busy: boolean; onSave: (s: PdnSliceConfig) => void; onCancel: () => void }) {
  const [d, setD] = useState(initial);
  const set = (p: Partial<Draft>) => setD((cur) => ({ ...cur, ...p }));
  const id = d.id.trim().toLowerCase();
  const idError = isNew && takenIds.includes(id) ? "Already used" : undefined;
  const ippt = d.forwardingMode === "ippt";
  const invalid = !id || Boolean(idError) || (Object.keys(NUMS) as NumKey[]).some((k) => rangeError(d[k], NUMS[k][1], NUMS[k][2]));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (invalid || busy) return;
    const num = (k: NumKey) => intIn(d[k], NUMS[k][1], NUMS[k][2]) ?? NUMS[k][1];
    onSave({ ...d, id, name: d.name.trim() || id, profileIndex: num("profileIndex"), muxId: num("muxId"), vlanId: num("vlanId"), ipptMac: ippt ? orNull(d.ipptMac) : null, subnetCidr: ippt ? null : orNull(d.subnetCidr) });
  };
  return (
    <form onSubmit={submit} className="space-y-2.5 rounded-xl border border-accent/40 bg-fill/40 p-3">
      <div className="font-semibold text-ink">{isNew ? "Add slice" : `Edit ${initial.name}`}</div>
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
        <TextField label="Slice ID" value={d.id} onChange={(x) => set({ id: x })} disabled={!isNew} error={idError} placeholder="iot" />
        <TextField label="Slice name" value={d.name} onChange={(name) => set({ name })} mono={false} />
        <SelectField label="IP family" value={d.ipFamily} onChange={(ipFamily) => set({ ipFamily })} options={[["ipv4v6", "IPv4 and IPv6"], ["ipv4", "IPv4 only"], ["ipv6", "IPv6 only"]]} />
        {(Object.keys(NUMS) as NumKey[]).map((k) => (
          <TextField key={k} label={NUMS[k][0]} value={d[k]} onChange={(x) => set({ [k]: x })} error={rangeError(d[k], NUMS[k][1], NUMS[k][2])} numeric />
        ))}
        <SelectField label="LAN port" value={d.parentIface} onChange={(parentIface) => set({ parentIface })} options={[["eth0", "eth0"], ["br-lan", "br-lan"]]} />
        <SelectField label="Forwarding" value={d.forwardingMode} onChange={(forwardingMode) => set({ forwardingMode })} options={[["nat", "NAT"], ["ippt", "Passthrough"]]} />
        {ippt ? (
          <TextField label="Passthrough MAC" value={d.ipptMac ?? ""} onChange={(ipptMac) => set({ ipptMac })} placeholder="aa:bb:cc:dd:ee:ff" hint="Optional" />
        ) : (
          <TextField label="VLAN subnet" value={d.subnetCidr ?? ""} onChange={(subnetCidr) => set({ subnetCidr })} placeholder="10.200.10.1/24" hint="Optional" />
        )}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <CheckField label="Slice is on" checked={d.enabled} onChange={(enabled) => set({ enabled })} />
        <div className="flex gap-1.5">
          <button type="button" onClick={onCancel} className="og-btn og-btn-ghost og-btn-sm">Cancel</button>
          <button type="submit" disabled={busy || invalid} className="og-btn og-btn-primary og-btn-sm">{isNew ? "Add slice" : "Save slice"}</button>
        </div>
      </div>
    </form>
  );
}
