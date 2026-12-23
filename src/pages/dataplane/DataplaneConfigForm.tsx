import { useMemo } from "react";
import { saveDataplaneConfig } from "@/lib/api";
import type { DataplaneConfigView, DataplaneSnapshotView, WdsProfileSummary } from "@/types/cellcore";
import { CheckField, Disclosure, Panel, SelectField, TextField, withStored } from "./form";
import { intIn, rangeError, useAction, useDraft } from "./use-form";

const NUMBER_RANGES = { muxId: [1, 254], epType: [1, 16], epIfaceId: [1, 32], profileIndex: [1, 24], ipptVlan: [0, 4094], routeTable: [1, 4294967295] } as const;
type NumKey = keyof typeof NUMBER_RANGES;
/** Tables the daemon refuses: the kernel's local table and the WARP table. */
const PROTECTED_TABLES = [255, 51820];

function toView(c: DataplaneConfigView) {
  return {
    ...c,
    muxId: String(c.muxId), epType: String(c.epType), epIfaceId: String(c.epIfaceId), profileIndex: String(c.profileIndex),
    ipptVlan: String(c.ipptVlan), routeTable: String(c.routeTable), ipptMac: c.ipptMac ?? "",
    flowOffload: Boolean(c.flowOffload),
  };
}

export const profileLabel = (p: WdsProfileSummary) => `${p.index}: ${p.apn || "no APN"}${p.name && p.name !== p.apn ? ` (${p.name})` : ""}`;

export function DataplaneConfigForm({ config, wdsProfiles }: { config: DataplaneConfigView; wdsProfiles: WdsProfileSummary[] }) {
  const { busy, run } = useAction("Data connection change failed");
  const source = useMemo(() => toView(config), [config]);
  const { value, changedKeys, dirty, set, reset } = useDraft(source);
  const v = value ?? source;

  const numError = (k: NumKey) => rangeError(v[k], NUMBER_RANGES[k][0], NUMBER_RANGES[k][1]);
  const tableError = numError("routeTable") ?? (PROTECTED_TABLES.includes(Number(v.routeTable)) ? "This table is reserved" : undefined);
  const invalid = (Object.keys(NUMBER_RANGES) as NumKey[]).some((k) => changedKeys.includes(k) && (k === "routeTable" ? tableError : numError(k)));

  const save = () => {
    // Only what changed goes out: the daemon keeps the rest, and picks the mux ID itself when
    // the interface changes and the mux ID was left alone.
    const body: Record<string, unknown> = {};
    for (const k of changedKeys) {
      if (k in NUMBER_RANGES) body[k] = intIn(v[k as NumKey], NUMBER_RANGES[k as NumKey][0], NUMBER_RANGES[k as NumKey][1]);
      else if (k === "ipptMac") body[k] = v.ipptMac.trim();
      else body[k] = typeof v[k] === "string" ? (v[k] as string).trim() : v[k];
    }
    // Native mode refuses passthrough without a MAC unless learning the first device is asked for.
    if (v.ippt && !v.ipptMac.trim() && ("ippt" in body || "ipptMac" in body)) body.ipptMac = "auto";
    void run(
      "dataplane",
      () => saveDataplaneConfig(body),
      (res) => {
        const snap = res.snapshot as DataplaneSnapshotView | undefined;
        const warnings = [...(snap?.warnings ?? []), ...(snap?.kernel?.tuningWarnings ?? [])];
        return { title: "Data connection saved", detail: warnings.join(" ") || undefined, tone: warnings.length ? "info" : "success" };
      },
      ["dataplane-status", "network-lan", "dataplane-lan"],
      reset
    );
  };

  const coexist = v.mode === "coexist";
  const wdsOptions = withStored(wdsProfiles.map((p) => [String(p.index), profileLabel(p)] as const), v.profileIndex);

  return (
    <Panel title="Data connection">
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <SelectField
          label="Who runs the data session"
          value={v.mode}
          onChange={(mode) => set({ mode: mode as DataplaneConfigView["mode"] })}
          options={[["coexist", "Modem firmware (coexist)"], ["native", "CellCore (native)"]]}
        />
        <SelectField label="IP family" value={v.ipFamily} onChange={(ipFamily) => set({ ipFamily: ipFamily as DataplaneConfigView["ipFamily"] })} options={[["ipv4v6", "IPv4 and IPv6"], ["ipv4", "IPv4 only"], ["ipv6", "IPv6 only"]]} />
        {wdsProfiles.length > 0 ? (
          <SelectField label="Modem data profile" value={v.profileIndex} onChange={(profileIndex) => set({ profileIndex })} options={wdsOptions} />
        ) : (
          <TextField label="Modem data profile (1 to 24)" value={v.profileIndex} onChange={(profileIndex) => set({ profileIndex })} error={numError("profileIndex")} numeric />
        )}
      </div>
      {coexist && (
        <p className="rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-warn-ink">
          The modem firmware runs the connection in this mode. IP family, data profile, passthrough, the DMZ host, IPv6 sharing, the
          carrier's DNS and the routing table only take effect when CellCore runs it.
        </p>
      )}

      <CheckField label="IP passthrough" hint="Gives the carrier address to one device behind the gateway." checked={v.ippt} onChange={(ippt) => set({ ippt })} />
      {v.ippt && (
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          <TextField label="Device MAC address" value={v.ipptMac} onChange={(ipptMac) => set({ ipptMac })} placeholder="aa:bb:cc:dd:ee:ff" hint="Empty learns the first device" />
          <SelectField label="Passthrough port (hardware offload)" value={v.ipptDevType} onChange={(d) => set({ ipptDevType: d as DataplaneConfigView["ipptDevType"] })} options={[["eth0", "eth0"], ["eth1", "eth1"], ["usb", "USB"], ["any", "Any port"]]} />
          <TextField label="VLAN" value={v.ipptVlan} onChange={(ipptVlan) => set({ ipptVlan })} error={numError("ipptVlan")} hint="0 for untagged; hardware offload only" numeric />
          <CheckField className="sm:col-span-3" label="Skip NAT for the passthrough device" hint="Always the case while the firewall is on" checked={v.ipptSkipNat} onChange={(ipptSkipNat) => set({ ipptSkipNat })} />
        </div>
      )}

      <Disclosure title="Offload, DNS and IPv6 sharing">
        <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
          <CheckField label="Keep the software shortcuts off" hint="They would take traffic from the hardware offload" checked={v.preserveIpaOffload} onChange={(preserveIpaOffload) => set({ preserveIpaOffload })} />
          <CheckField label="Share the IPv6 prefix with the LAN" checked={v.ipv6PrefixSharing} onChange={(ipv6PrefixSharing) => set({ ipv6PrefixSharing })} />
          <CheckField label="The gateway itself uses the carrier's DNS servers" hint="Devices get them too, unless you set others under Addresses" checked={v.manageDns} onChange={(manageDns) => set({ manageDns })} />
          <CheckField label="Software flow offload" hint="Only while the firewall is off; otherwise it is set there" checked={v.flowOffload} onChange={(flowOffload) => set({ flowOffload })} />
        </div>
      </Disclosure>

      <Disclosure title="Modem link details" note={`${v.iface}, mux ${v.muxId}`}>
        <p className="text-[11px] text-muted">These identify the modem's data channel. Wrong values stop the native data session.</p>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <TextField label="Cellular interface" value={v.iface} onChange={(iface) => set({ iface })} hint="rmnet_data or wwan interface" />
          <TextField label="Mux ID (1 to 254)" value={v.muxId} onChange={(muxId) => set({ muxId })} error={numError("muxId")} numeric />
          <TextField label="Endpoint type (1 to 16)" value={v.epType} onChange={(epType) => set({ epType })} error={numError("epType")} numeric />
          <TextField label="Endpoint interface (1 to 32)" value={v.epIfaceId} onChange={(epIfaceId) => set({ epIfaceId })} error={numError("epIfaceId")} numeric />
          <TextField label="Routing table" value={v.routeTable} onChange={(routeTable) => set({ routeTable })} error={changedKeys.includes("routeTable") ? tableError : undefined} hint="254 is the main table. Another one also needs its own routing rule, which CellCore does not add" numeric />
        </div>
      </Disclosure>

      <div className="flex flex-wrap items-center justify-end gap-1.5">
        {dirty && <button type="button" disabled={busy != null} onClick={reset} className="og-btn og-btn-ghost og-btn-sm">Discard</button>}
        <button type="button" disabled={busy != null || !dirty || invalid} onClick={save} className="og-btn og-btn-primary og-btn-sm">
          {busy ? "Applying…" : "Apply data connection"}
        </button>
      </div>
    </Panel>
  );
}
