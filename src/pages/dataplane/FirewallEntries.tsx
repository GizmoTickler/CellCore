import { useState } from "react";
import { Plus } from "lucide-react";
import { deleteFirewallRule, deletePortForward, upsertFirewallRule, upsertPortForward, type FirewallRule, type PortForward } from "@/lib/api";
import { EntryFormActions, EntryRow, orNull } from "./EntryRow";
import { CheckField, Panel, SelectField, TextField } from "./form";
import { useAction } from "./use-form";

const REFRESH = ["dataplane-firewall", "banner-firewall"];
const PORT = /^\d{1,5}(-\d{1,5})?$/;
const portError = (text: string | null | undefined, required = false) =>
  !text?.trim() ? (required ? "Needed" : undefined) : PORT.test(text.trim()) ? undefined : "A port, or a range like 8000-8100";
const has = (query: string, ...parts: Array<string | null | undefined>) => !query || parts.join(" ").toLowerCase().includes(query);

const NEW_FORWARD: PortForward = { id: "", name: "", enabled: true, proto: "tcp", srcCidr: null, externalPort: "", internalIp: "", internalPort: null };
const PF_PROTO = [["tcp", "TCP"], ["udp", "UDP"], ["both", "TCP and UDP"]] as const;

export function PortForwards({ items, query }: { items: PortForward[]; query: string }) {
  const { busy, run } = useAction("Port forward not saved");
  const [d, setD] = useState<PortForward | null>(null);
  const set = (p: Partial<PortForward>) => setD((cur) => (cur ? { ...cur, ...p } : cur));
  const shown = items.filter((p) => has(query, p.name, p.externalPort, p.internalIp, p.internalPort, p.srcCidr));
  const save = (pf: PortForward, done: string, close: boolean) =>
    void run("save", () => upsertPortForward(pf), done, REFRESH, close ? () => setD(null) : undefined);

  return (
    <Panel
      title={`Port forwards (${items.length})`}
      aside={!d && <button type="button" onClick={() => setD(NEW_FORWARD)} className="og-btn og-btn-sm"><Plus className="h-3.5 w-3.5" aria-hidden />Add forward</button>}
    >
      {d && (
        <div className="space-y-2.5 rounded-xl border border-accent/40 bg-raised/60 p-2.5">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <TextField label="Forward name" value={d.name} onChange={(name) => set({ name })} mono={false} />
            <SelectField label="Protocol" value={d.proto} onChange={(proto) => set({ proto })} options={PF_PROTO} />
            <TextField label="Outside port" value={d.externalPort} onChange={(externalPort) => set({ externalPort })} error={d.externalPort ? portError(d.externalPort) : undefined} placeholder="443 or 8000-8100" />
            <TextField label="Send to IPv4 address" value={d.internalIp} onChange={(internalIp) => set({ internalIp })} placeholder="192.168.1.10" />
            <TextField label="Inside port" value={d.internalPort ?? ""} onChange={(internalPort) => set({ internalPort })} error={portError(d.internalPort)} hint="Empty uses the outside port" />
            <TextField label="Allowed from" value={d.srcCidr ?? ""} onChange={(srcCidr) => set({ srcCidr })} placeholder="203.0.113.0/24" hint="Empty allows any source" />
          </div>
          <CheckField label="Forward is on" checked={d.enabled} onChange={(enabled) => set({ enabled })} />
          <EntryFormActions
            busy={busy != null}
            disabled={!d.name.trim() || !d.internalIp.trim() || Boolean(portError(d.externalPort, true) ?? portError(d.internalPort))}
            saveLabel={d.id ? "Save forward" : "Add forward"}
            onCancel={() => setD(null)}
            onSave={() =>
              save(
                { ...d, id: d.id || `pf-${Date.now()}`, name: d.name.trim(), externalPort: d.externalPort.trim(), internalIp: d.internalIp.trim(), internalPort: orNull(d.internalPort), srcCidr: orNull(d.srcCidr) },
                "Port forward saved",
                true
              )
            }
          />
        </div>
      )}
      {shown.length === 0 ? (
        <p className="text-muted">{items.length ? "Nothing matches." : "None yet."}</p>
      ) : (
        <ul className="space-y-1.5">
          {shown.map((pf) => (
            <EntryRow
              key={pf.id}
              name={pf.name}
              enabled={pf.enabled}
              busy={busy != null}
              detail={`${pf.proto === "both" ? "tcp+udp" : pf.proto} ${pf.externalPort} to ${pf.internalIp}:${pf.internalPort || pf.externalPort}, from ${pf.srcCidr || "anywhere"}`}
              onToggle={() => save({ ...pf, enabled: !pf.enabled }, pf.enabled ? "Port forward turned off" : "Port forward turned on", false)}
              onEdit={() => setD(pf)}
              onDelete={() => void run("delete", () => deletePortForward(pf.id), "Port forward deleted", REFRESH, () => setD((cur) => (cur?.id === pf.id ? null : cur)))}
            />
          ))}
        </ul>
      )}
    </Panel>
  );
}

const NEW_RULE: FirewallRule = { id: "", name: "", enabled: true, direction: "wan_in", proto: "tcp", srcCidr: null, dstCidr: null, dstPort: null, action: "accept" };
const DIRECTIONS = [["wan_in", "From the internet to the gateway"], ["wan_forward", "From the internet to a LAN device (IPv6)"], ["lan_forward", "From the LAN outward"], ["wan_out", "From the gateway outward"]] as const;
const RULE_PROTO = [["any", "Any"], ...PF_PROTO, ["icmp", "ICMP (IPv4)"], ["icmpv6", "ICMP (IPv6)"]] as const;
const ACTIONS = [["accept", "Allow"], ["drop", "Drop silently"], ["reject", "Refuse"]] as const;
/** The gateway keeps its own SSH and web ports closed to the internet before any rule is read. */
function closedPort(r: FirewallRule, sshPort: number): boolean {
  if (r.direction !== "wan_in" || r.action !== "accept" || (r.proto !== "tcp" && r.proto !== "both") || !r.dstPort?.trim()) return false;
  const [lo, hi = lo] = r.dstPort.split("-").map(Number);
  return [sshPort, 80, 443].some((p) => p >= lo && p <= hi);
}
const hasPorts = (proto: string) => proto === "tcp" || proto === "udp" || proto === "both";
const labelOf = (opts: ReadonlyArray<readonly [string, string]>, v: string) => opts.find(([k]) => k === v)?.[1] ?? v;

export function FirewallRules({ items, query, sshPort }: { items: FirewallRule[]; query: string; sshPort: number }) {
  const { busy, run } = useAction("Firewall rule not saved");
  const [d, setD] = useState<FirewallRule | null>(null);
  const set = (p: Partial<FirewallRule>) => setD((cur) => (cur ? { ...cur, ...p } : cur));
  const toLan = d?.direction === "wan_forward";
  const shown = items.filter((r) => has(query, r.name, r.direction, r.proto, r.dstPort, r.srcCidr, r.dstCidr, r.action));
  const save = (rule: FirewallRule, done: string, close: boolean) =>
    void run("save", () => upsertFirewallRule(rule), done, REFRESH, close ? () => setD(null) : undefined);

  return (
    <Panel
      title={`Rules (${items.length})`}
      aside={!d && <button type="button" onClick={() => setD(NEW_RULE)} className="og-btn og-btn-sm"><Plus className="h-3.5 w-3.5" aria-hidden />Add rule</button>}
    >
      {d && (
        <div className="space-y-2.5 rounded-xl border border-accent/40 bg-raised/60 p-2.5">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <TextField label="Rule name" value={d.name} onChange={(name) => set({ name })} mono={false} />
            <SelectField label="Action" value={d.action} onChange={(action) => set({ action })} options={ACTIONS} />
            <SelectField label="Direction" value={d.direction} onChange={(direction) => set({ direction })} options={DIRECTIONS} />
            <SelectField label="Protocol" value={d.proto} onChange={(proto) => set({ proto })} options={RULE_PROTO} />
            <TextField label="Source" value={d.srcCidr ?? ""} onChange={(srcCidr) => set({ srcCidr })} placeholder="203.0.113.0/24" hint="Address or range; empty for any" />
            <TextField label="Destination" value={d.dstCidr ?? ""} onChange={(dstCidr) => set({ dstCidr })} placeholder={toLan ? "::1a2b:3c4d:5e6f:7081" : "2001:db8::/32"} hint={toLan ? "The device's address without the carrier's part (its last four groups), so the rule survives a new network" : "Address or range; empty for any"} />
            {hasPorts(d.proto) && <TextField label="Destination port" value={d.dstPort ?? ""} onChange={(dstPort) => set({ dstPort })} error={portError(d.dstPort)} hint="Empty for any" />}
          </div>
          {closedPort(d, sshPort) && (
            <p className="rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-warn-ink">
              SSH ({sshPort}), 80 and 443 of the gateway stay closed to the internet whatever a rule says. Reach the gateway through a tunnel instead.
            </p>
          )}
          {toLan && <p className="text-muted">Works while the IPv6 prefix is shared with the LAN, and only if the carrier lets connections in. For IPv4, add a port forward.</p>}
          <CheckField label="Rule is on" checked={d.enabled} onChange={(enabled) => set({ enabled })} />
          <EntryFormActions
            busy={busy != null}
            disabled={!d.name.trim() || (toLan && d.action === "accept" && !d.dstCidr?.trim()) || (hasPorts(d.proto) && Boolean(portError(d.dstPort)))}
            saveLabel={d.id ? "Save rule" : "Add rule"}
            onCancel={() => setD(null)}
            onSave={() =>
              save(
                { ...d, id: d.id || `rule-${Date.now()}`, name: d.name.trim(), srcCidr: orNull(d.srcCidr), dstCidr: orNull(d.dstCidr), dstPort: hasPorts(d.proto) ? orNull(d.dstPort) : null },
                "Rule saved",
                true
              )
            }
          />
        </div>
      )}
      {shown.length === 0 ? (
        <p className="text-muted">{items.length ? "Nothing matches." : "None yet."}</p>
      ) : (
        <ul className="space-y-1.5">
          {shown.map((r) => (
            <EntryRow
              key={r.id}
              name={r.name}
              enabled={r.enabled}
              busy={busy != null}
              detail={`${closedPort(r, sshPort) ? "No effect: this port of the gateway stays closed. " : ""}${labelOf(ACTIONS, r.action)}: ${labelOf(RULE_PROTO, r.proto)}${r.dstPort ? ` port ${r.dstPort}` : ""}, ${r.srcCidr || "any"} to ${r.dstCidr || "any"}. ${labelOf(DIRECTIONS, r.direction)}`}
              onToggle={() => save({ ...r, enabled: !r.enabled }, r.enabled ? "Rule turned off" : "Rule turned on", false)}
              onEdit={() => setD(r)}
              onDelete={() => void run("delete", () => deleteFirewallRule(r.id), "Rule deleted", REFRESH, () => setD((cur) => (cur?.id === r.id ? null : cur)))}
            />
          ))}
        </ul>
      )}
    </Panel>
  );
}
