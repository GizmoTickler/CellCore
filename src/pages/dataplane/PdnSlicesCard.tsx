import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Plus, Trash2 } from "lucide-react";
import { getDataplaneProfiles } from "@/lib/api";
import { deletePdnSlice, getPdnSlices, replacePdnSlices, upsertPdnSlice, type PdnSliceConfig, type PdnSliceRuntime } from "@/lib/api/dataplane";
import { formatBytes, NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import type { WdsProfileSummary } from "@/types/cellcore";
import { CARRIER_OWN } from "./cellular-actions";
import { orNull } from "./EntryRow";
import { CheckField, Rows, SelectField, TextField, withStored } from "./form";
import { intIn, rangeError, useAction } from "./use-form";

type Slices = PdnSliceConfig[];

const REFRESH = ["dataplane-slices"];
const NUMS = { profileIndex: ["Modem data profile (1 to 24)", 1, 24], muxId: ["Mux ID (2 to 8)", 2, 8], vlanId: ["VLAN (2 to 4094)", 2, 4094] } as const;
type NumKey = keyof typeof NUMS;
type Draft = Omit<PdnSliceConfig, NumKey> & Record<NumKey, string>;
const NEW: Draft = { id: "", name: "", enabled: true, profileIndex: "", ipFamily: "ipv4v6", muxId: "", vlanId: "", parentIface: "eth0", forwardingMode: "nat", ipptMac: null, subnetCidr: null };

/** A new slice with numbers and addresses that nothing uses yet. */
function newDraft(slices: Slices, mainMux: number | undefined, profiles: WdsProfileSummary[]): Draft {
  const free = (from: number, taken: (number | undefined)[]) => {
    let n = from;
    while (taken.includes(n)) n += 1;
    return n;
  };
  const net = free(10, slices.map((s) => Number(/^10\.200\.(\d+)\./.exec(s.subnetCidr ?? "")?.[1])));
  const own = profiles.find((p) => p.index !== 1 && !CARRIER_OWN.test(p.apn) && !slices.some((s) => s.profileIndex === p.index));
  return {
    ...NEW,
    profileIndex: own ? String(own.index) : "",
    muxId: String(free(2, [mainMux, ...slices.map((s) => s.muxId)])),
    vlanId: String(free(100, slices.map((s) => s.vlanId))),
    subnetCidr: `10.200.${net}.1/24`,
  };
}

const BEARER: Record<string, [text: string, tone: PillTone]> = {
  connected: ["Connected", "good"],
  connecting: ["Connecting", "accent"],
  no_sim_or_rf: ["No SIM or signal", "warn"],
  refused: ["Refused by the network", "bad"],
  disabled: ["Off", "neutral"],
  error: ["Failed", "bad"],
};

export function PdnSlicesCard() {
  const { busy, run } = useAction("VLAN slice change failed");
  const q = useQuery({ queryKey: ["dataplane-slices"], queryFn: getPdnSlices, refetchInterval: 15_000 });
  const [d, setD] = useState<{ draft: Draft; isNew: boolean } | null>(null);
  const [armed, setArmed] = useState<string | null>(null);
  const slices = q.data?.config.slices ?? [];
  const profQ = useQuery({ queryKey: ["dataplane-profiles"], queryFn: () => getDataplaneProfiles<{ profiles?: WdsProfileSummary[] }>() });
  const modem = profQ.data?.profiles ?? [];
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
          <button type="button" disabled={slices.length >= 4} onClick={() => setD({ draft: newDraft(slices, q.data.mainMuxId, modem), isNew: true })} className="og-btn og-btn-sm">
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
            others={slices.filter((s) => d.isNew || s.id !== d.draft.id)}
            mainMux={q.data?.mainMuxId}
            profiles={modem}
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
                  ["Devices", sl.enabled && rt ? rt.devices.length === 0 ? "None with an address yet" : <span className="break-all">{rt.devices.map((x) => `${x.hostname || x.mac} (${x.ip})`).join(", ")}</span> : null],
                  ["Traffic", rt?.rxBytes != null ? `${formatBytes(rt.rxBytes)} down, ${formatBytes(rt.txBytes)} up` : null],
                  ["Routing", rt ? `table ${rt.routeTable}, rule priority ${rt.rulePriority}` : null],
                ]}
              />
              {rt?.lastError && <p className="break-words text-warn-ink">{rt.lastError}</p>}
              <div className="flex flex-wrap items-center justify-end gap-1">
                {sl.enabled && rt && !rt.active && armed !== sl.id && (
                  <button type="button" disabled={blocked} onClick={() => replace(slices, "Tried again")} className="og-btn og-btn-ghost og-btn-sm">Try again</button>
                )}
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

function SliceForm({ initial, isNew, others, mainMux, profiles, busy, onSave, onCancel }: { initial: Draft; isNew: boolean; others: Slices; mainMux: number | undefined; profiles: WdsProfileSummary[]; busy: boolean; onSave: (s: PdnSliceConfig) => void; onCancel: () => void }) {
  const [d, setD] = useState(initial);
  const set = (p: Partial<Draft>) => setD((cur) => ({ ...cur, ...p }));
  const id = d.id.trim().toLowerCase();
  const idError = isNew && others.some((s) => s.id === id) ? "Already used" : undefined;
  const numError = (k: NumKey) => {
    const n = Number(d[k]);
    if (k === "muxId" && n === mainMux) return "Used by the main connection";
    if (k !== "profileIndex" && others.some((s) => s[k] === n)) return "Used by another slice";
    return rangeError(d[k], NUMS[k][1], NUMS[k][2]);
  };
  const ippt = d.forwardingMode === "ippt";
  const invalid = !id || Boolean(idError) || (Object.keys(NUMS) as NumKey[]).some((k) => numError(k));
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
        {profiles.length > 0 && (
          <SelectField
            label="Modem data profile"
            value={d.profileIndex}
            onChange={(profileIndex) => set({ profileIndex })}
            options={[...(d.profileIndex ? [] : [["", "Choose one"] as const]), ...withStored(profiles.map((p) => [String(p.index), `${p.index}: ${p.apn || "no APN"}`] as const), d.profileIndex)]}
            hint="Add and change them under Data session"
          />
        )}
        {(Object.keys(NUMS) as NumKey[]).filter((k) => k !== "profileIndex" || profiles.length === 0).map((k) => (
          <TextField key={k} label={NUMS[k][0]} value={d[k]} onChange={(x) => set({ [k]: x })} error={numError(k)} numeric />
        ))}
        <SelectField label="LAN port" value={d.parentIface} onChange={(parentIface) => set({ parentIface })} options={[["eth0", "eth0"], ["br-lan", "br-lan"]]} />
        <SelectField label="Forwarding" value={d.forwardingMode} onChange={(forwardingMode) => set({ forwardingMode })} options={[["nat", "NAT"], ["ippt", "Passthrough"]]} />
        {ippt ? (
          <TextField label="Passthrough MAC" value={d.ipptMac ?? ""} onChange={(ipptMac) => set({ ipptMac })} placeholder="aa:bb:cc:dd:ee:ff" hint="Leave empty for the first device that asks" />
        ) : (
          <TextField label="VLAN subnet" value={d.subnetCidr ?? ""} onChange={(subnetCidr) => set({ subnetCidr })} placeholder="10.200.10.1/24" hint="Devices get addresses from it. Without one, they get no IPv4." />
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
