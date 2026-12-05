import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Plus } from "lucide-react";
import { Badge, Button, Callout, Card, CardHeader, DataTable, EmptyState, Input, Modal, Select, Skeleton, StateWord, Switch, Tabs, type Column, type Tone } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { DialogFooter, LoadError, Mono, Pre, StackField, adminSend, errText, useAdmin, useGuarded } from "./shared";

interface Zone {
  id: string;
  name: string;
  networks: string[];
  input: string;
  output: string;
  forward: string;
  masq: boolean;
  mtuFix?: boolean;
}
interface Entry {
  id: string;
  enabled: boolean;
  name?: string;
  src?: string;
  dest?: string;
  proto?: string;
  src_ip?: string;
  src_port?: string;
  src_dport?: string;
  dest_ip?: string;
  dest_port?: string;
  family?: string;
  target?: string;
  passthrough?: boolean;
}
interface Pending {
  token: string;
  secondsLeft: number;
  summary: string;
}
interface FwResp {
  zones: Zone[];
  forwardings: { id: string; src: string; dest: string; enabled: boolean }[];
  rules: Entry[];
  redirects: Entry[];
  includes: { id: string; path: string; type: string; enabled: boolean }[];
  hardening: { path: string; size: number; content: string; truncated: boolean }[];
  pending: Pending | null;
  confirmSecs: number;
}

const POLICY: Record<string, [Tone, string]> = { ACCEPT: ["good", "Allow"], REJECT: ["bad", "Refuse"], DROP: ["bad", "Drop"] };
const PROTOS = [
  ["tcp udp", "TCP and UDP"],
  ["tcp", "TCP"],
  ["udp", "UDP"],
  ["icmp", "ICMP (ping)"],
  ["all", "Any"],
];
const protoWord = (p?: string) => PROTOS.find(([v]) => v === (p || "tcp udp"))?.[1] ?? p ?? "";

function Policy({ value, off = false }: { value?: string; off?: boolean }) {
  const [tone, word] = POLICY[value ?? ""] ?? ["muted", value ?? "—"];
  return <StateWord tone={off ? "muted" : tone}>{word}</StateWord>;
}

/* ───────────── Commit-confirm banner ───────────── */

function usePending(initial: Pending | null | undefined, onSettled: () => void) {
  const toast = useToastStore((s) => s.push);
  const [p, setP] = useState<(Pending & { auto: boolean; phase: "verifying" | "waiting" }) | null>(null);
  const settled = useRef(onSettled);
  settled.current = onSettled;
  /** Tokens already confirmed or reverted here; stale query data must not resurrect them. */
  const handled = useRef(new Set<string>());

  useEffect(() => {
    if (initial && !p && !handled.current.has(initial.token)) setP({ ...initial, auto: false, phase: "waiting" });
  }, [initial, p]);

  useEffect(() => {
    if (!p) return;
    const t = window.setInterval(() => setP((x) => (x ? { ...x, secondsLeft: Math.max(0, x.secondsLeft - 1) } : x)), 1000);
    return () => window.clearInterval(t);
  }, [p?.token]);

  const confirm = async (token: string) => {
    handled.current.add(token);
    try {
      await adminSend("POST", "/firewall/confirm", { token });
      toast("Firewall change kept", "success", "This browser can still reach the gateway.");
    } catch (e) {
      toast("Couldn't confirm the firewall change", "error", `${errText(e)}. The previous rules come back by themselves.`);
    } finally {
      setP(null);
      settled.current();
    }
  };

  const revert = async (token: string) => {
    handled.current.add(token);
    try {
      await adminSend("POST", "/firewall/revert", { token });
      toast("Firewall change undone", "info");
    } catch (e) {
      toast("Couldn't undo the change", "error", errText(e));
    } finally {
      setP(null);
      settled.current();
    }
  };

  /** Called with the server's pending record after a successful change. */
  const start = (pending: Pending) => {
    setP({ ...pending, auto: true, phase: "verifying" });
    // Give fw4 a moment, then prove this browser still reaches the gateway.
    window.setTimeout(() => void confirm(pending.token), 3000);
  };

  const banner = p ? (
    <Callout
      className="mt-4"
      tone="warn"
      role="status"
      title={p.phase === "verifying" ? "Checking that you can still reach the gateway…" : "A firewall change is waiting to be kept"}
      action={
        !p.auto && (
          <span className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => void revert(p.token)}>
              Undo now
            </Button>
            <Button size="sm" variant="primary" onClick={() => void confirm(p.token)}>
              Keep the change
            </Button>
          </span>
        )
      }
    >
      {p.summary}. Unless it is kept within <b className="qm-fig">{p.secondsLeft} s</b>, the previous rules are put back.
    </Callout>
  ) : null;
  return { start, banner, active: !!p };
}

/* ───────────── Forms ───────────── */

interface FormState {
  kind: "redirect" | "rule";
  id?: string;
  v: Record<string, string>;
  enabled: boolean;
}

function blankRedirect(): FormState {
  return { kind: "redirect", v: { name: "", proto: "tcp udp", src: "wan", src_dport: "", dest_ip: "", dest_port: "", src_ip: "" }, enabled: true };
}
function blankRule(): FormState {
  return { kind: "rule", v: { name: "", src: "wan", dest: "", proto: "tcp udp", dest_port: "", src_ip: "", dest_ip: "", family: "any", target: "ACCEPT" }, enabled: true };
}
function fromEntry(kind: "redirect" | "rule", e: Entry): FormState {
  const base = kind === "redirect" ? blankRedirect() : blankRule();
  const v = { ...base.v };
  for (const k of Object.keys(v)) {
    const val = (e as unknown as Record<string, unknown>)[k];
    if (typeof val === "string") v[k] = val;
  }
  if (kind === "rule" && !e.family) v.family = "any";
  if (kind === "redirect" && !e.proto) v.proto = "tcp udp";
  return { kind, id: e.id, v, enabled: e.enabled };
}

function Buttons({ onClose, disabled, onDelete }: { onClose: () => void; disabled?: boolean; onDelete?: () => void }) {
  return (
    <DialogFooter className={onDelete ? "lg:justify-between" : undefined}>
      {onDelete && (
        <Button variant="danger" onClick={onDelete}>
          Delete
        </Button>
      )}
      <div className="flex flex-col-reverse gap-2 lg:flex-row [&>.qm-btn]:max-lg:w-full">
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={disabled}>
          Review
        </Button>
      </div>
    </DialogFooter>
  );
}

function EntryForm({ form, zones, onChange, onClose, onSubmit, onDelete }: { form: FormState; zones: Zone[]; onChange: (f: FormState) => void; onClose: () => void; onSubmit: () => void; onDelete?: () => void }) {
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => onChange({ ...form, v: { ...form.v, [k]: e.target.value } });
  const ports = ["tcp", "udp", "tcp udp"].includes(form.v.proto);
  const isRedirect = form.kind === "redirect";
  const portHint = ports ? undefined : "Ports apply to TCP and UDP only.";
  return (
    <Modal open onClose={onClose} title={`${form.id ? "Edit the" : "Add a"} ${isRedirect ? "port forward" : "traffic rule"}`}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit();
        }}
      >
        <div className="space-y-4">
          <StackField label="Name" htmlFor="fw-name">
            <Input id="fw-name" className="w-full" value={form.v.name} onChange={set("name")} required maxLength={64} autoFocus />
          </StackField>
          <div className="grid grid-cols-2 gap-3">
            <StackField label="Protocol" htmlFor="fw-proto">
              <Select id="fw-proto" className="w-full" value={form.v.proto} onChange={set("proto")}>
                {PROTOS.map(([v, l]) => (
                  <option key={v} value={v}>
                    {l}
                  </option>
                ))}
              </Select>
            </StackField>
            <StackField label={isRedirect ? "Arriving from" : "From zone"} htmlFor="fw-src">
              <Select id="fw-src" className="w-full" value={form.v.src} onChange={set("src")}>
                {!isRedirect && <option value="*">Any zone</option>}
                {zones.map((z) => (
                  <option key={z.id} value={z.name}>
                    {z.name}
                  </option>
                ))}
              </Select>
            </StackField>
          </div>
          {isRedirect ? (
            <>
              <div className="grid grid-cols-2 gap-3">
                <StackField label="Outside port" htmlFor="fw-sport" hint={portHint ?? "One port or a range, such as 8000-8100."}>
                  <Input id="fw-sport" className="w-full font-mono" value={form.v.src_dport} onChange={set("src_dport")} disabled={!ports} inputMode="numeric" />
                </StackField>
                <StackField label="Inside port" htmlFor="fw-dport" hint={portHint ?? "Blank keeps the same port."}>
                  <Input id="fw-dport" className="w-full font-mono" value={form.v.dest_port} onChange={set("dest_port")} disabled={!ports} inputMode="numeric" />
                </StackField>
              </div>
              <StackField label="Send to" htmlFor="fw-dip" hint="The address of the local device that receives the traffic.">
                <Input id="fw-dip" className="w-full font-mono" value={form.v.dest_ip} onChange={set("dest_ip")} placeholder="192.168.1.20" />
              </StackField>
              <StackField label="Only from" htmlFor="fw-sip" hint="Optional. One address or a range such as 203.0.113.0/24.">
                <Input id="fw-sip" className="w-full font-mono" value={form.v.src_ip} onChange={set("src_ip")} placeholder="Anyone" />
              </StackField>
            </>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-3">
                <StackField label="Going to" htmlFor="fw-dest">
                  <Select id="fw-dest" className="w-full" value={form.v.dest} onChange={set("dest")}>
                    <option value="">This gateway</option>
                    <option value="*">Any zone</option>
                    {zones.map((z) => (
                      <option key={z.id} value={z.name}>
                        Zone {z.name}
                      </option>
                    ))}
                  </Select>
                </StackField>
                <StackField label="Port" htmlFor="fw-rport" hint={portHint ?? "Blank matches every port."}>
                  <Input id="fw-rport" className="w-full font-mono" value={form.v.dest_port} onChange={set("dest_port")} disabled={!ports} inputMode="numeric" />
                </StackField>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <StackField label="From address" htmlFor="fw-rsip">
                  <Input id="fw-rsip" className="w-full font-mono" value={form.v.src_ip} onChange={set("src_ip")} placeholder="Any" />
                </StackField>
                <StackField label="To address" htmlFor="fw-rdip">
                  <Input id="fw-rdip" className="w-full font-mono" value={form.v.dest_ip} onChange={set("dest_ip")} placeholder="Any" />
                </StackField>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <StackField label="IP version" htmlFor="fw-fam">
                  <Select id="fw-fam" className="w-full" value={form.v.family} onChange={set("family")}>
                    <option value="any">IPv4 and IPv6</option>
                    <option value="ipv4">IPv4</option>
                    <option value="ipv6">IPv6</option>
                  </Select>
                </StackField>
                <StackField label="Then" htmlFor="fw-target" hint="Refuse answers the sender; Drop stays silent.">
                  <Select id="fw-target" className="w-full" value={form.v.target} onChange={set("target")}>
                    <option value="ACCEPT">Allow</option>
                    <option value="REJECT">Refuse</option>
                    <option value="DROP">Drop</option>
                  </Select>
                </StackField>
              </div>
            </>
          )}
          <Switch label="On" description="An entry that is off is kept but not applied." checked={form.enabled} onChange={(b) => onChange({ ...form, enabled: b })} />
        </div>
        <Buttons onClose={onClose} disabled={!form.v.name.trim()} onDelete={onDelete} />
      </form>
    </Modal>
  );
}

/* ───────────── View ───────────── */

type FwTab = "forwards" | "rules" | "zones" | "files";

export function FirewallView() {
  const q = useAdmin<FwResp>("/firewall");
  const qc = useQueryClient();
  const guard = useGuarded();
  const refresh = () => void qc.invalidateQueries({ queryKey: ["admin", "/firewall"] });
  const pend = usePending(q.data?.pending, refresh);
  const [form, setForm] = useState<FormState | null>(null);
  const [zoneForm, setZoneForm] = useState<Zone | null>(null);
  const [fwdForm, setFwdForm] = useState<{ src: string; dest: string } | null>(null);
  const [tab, setTab] = useState<FwTab>("forwards");

  if (q.isLoading) return <Skeleton className="mt-6 h-96" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the firewall" error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const secs = d.confirmSecs;
  const after = (r: { pending?: Pending }) => {
    if (r.pending) pend.start(r.pending);
    refresh();
  };
  const rollbackNote = (
    <p className="text-xs text-muted">
      The firewall reloads at once. If this page cannot reach the gateway within <span className="qm-fig">{secs} s</span> afterwards, for example because the
      change cut you off, the previous rules come back by themselves.
    </p>
  );

  const bodyOf = (f: FormState) =>
    f.kind === "redirect"
      ? { id: f.id, name: f.v.name, proto: f.v.proto, src: f.v.src, srcDport: f.v.src_dport, destIp: f.v.dest_ip, destPort: f.v.dest_port, srcIp: f.v.src_ip, enabled: f.enabled }
      : { id: f.id, name: f.v.name, src: f.v.src, dest: f.v.dest, proto: f.v.proto, destPort: f.v.dest_port, srcIp: f.v.src_ip, destIp: f.v.dest_ip, family: f.v.family, target: f.v.target, enabled: f.enabled };

  const send = (f: FormState, title: string) =>
    guard.run({
      title,
      body: rollbackNote,
      confirmLabel: "Apply",
      tone: "primary",
      action: (confirm) => adminSend<{ pending?: Pending }>("POST", f.kind === "redirect" ? "/firewall/redirect" : "/firewall/rule", { ...bodyOf(f), confirm }),
      onDone: after,
    });

  const submit = () => {
    if (!form) return;
    const f = form;
    setForm(null);
    send(f, `${f.id ? "Save" : "Add"} the ${f.kind === "redirect" ? "port forward" : "rule"} “${f.v.name}”?`);
  };

  const toggle = (kind: "redirect" | "rule", e: Entry, on: boolean) => send({ ...fromEntry(kind, e), enabled: on }, `Turn ${on ? "on" : "off"} “${e.name ?? e.id}”?`);

  const del = (kind: "redirect" | "rule", e: Pick<Entry, "id" | "name" | "passthrough" | "dest_ip">) =>
    guard.run({
      title: `Delete “${e.name ?? e.id}”?`,
      body: (
        <>
          {e.passthrough && (
            <Callout tone="warn" title="The router behind this gateway depends on this forward">
              It passes every port to <span className="qm-fig">{e.dest_ip}</span>. Without it that router loses its backup internet connection.
            </Callout>
          )}
          {rollbackNote}
        </>
      ),
      confirmLabel: "Delete",
      action: (confirm) => adminSend<{ pending?: Pending }>("DELETE", kind === "redirect" ? "/firewall/redirect" : "/firewall/rule", { id: e.id, confirm }),
      onDone: after,
    });

  const submitZone = () => {
    if (!zoneForm) return;
    const z = zoneForm;
    setZoneForm(null);
    guard.run({
      title: `Change the zone “${z.name}”?`,
      body: rollbackNote,
      confirmLabel: "Apply",
      tone: "primary",
      action: (confirm) =>
        adminSend<{ pending?: Pending }>("POST", "/firewall/zone", {
          id: z.id,
          input: z.input,
          output: z.output,
          forward: z.forward,
          masq: z.masq,
          mtuFix: !!z.mtuFix,
          confirm,
        }),
      onDone: after,
    });
  };

  const submitForwarding = () => {
    if (!fwdForm) return;
    const f = fwdForm;
    setFwdForm(null);
    guard.run({
      title: `Let traffic pass from ${f.src} to ${f.dest}?`,
      body: rollbackNote,
      confirmLabel: "Apply",
      tone: "primary",
      action: () => adminSend<{ pending?: Pending }>("POST", "/firewall/forwarding", { src: f.src, dest: f.dest, enabled: true }),
      onDone: after,
    });
  };

  const delForwarding = (f: { id: string; src: string; dest: string }) =>
    guard.run({
      title: `Stop traffic passing from ${f.src} to ${f.dest}?`,
      body: rollbackNote,
      confirmLabel: "Remove",
      action: (confirm) => adminSend<{ pending?: Pending }>("DELETE", "/firewall/forwarding", { id: f.id, confirm }),
      onDone: after,
    });

  const dim = (r: Entry) => (r.enabled ? "font-[550] text-ink" : "font-[550] text-muted");
  const onCol = (kind: "redirect" | "rule"): Column<Entry> => ({
    id: "on",
    header: "On",
    width: "56px",
    cell: (r) => <Switch checked={r.enabled} disabled={pend.active} ariaLabel={`${r.name ?? r.id} is on`} onChange={(v) => toggle(kind, r, v)} />,
  });
  const redirectCols: Array<Column<Entry>> = [
    onCol("redirect"),
    {
      id: "name",
      header: "Name",
      wrap: true,
      cell: (r) => (
        <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className={dim(r)}>{r.name || r.id}</span>
          {r.passthrough && <Badge variant={r.enabled ? "warning" : "neutral"}>Every port</Badge>}
        </span>
      ),
    },
    { id: "ext", header: "Outside port", num: true, priority: 2, cell: (r) => r.src_dport || "All" },
    {
      id: "to",
      header: "Sent to",
      num: true,
      priority: 2,
      cell: (r) => `${r.dest_ip || "This gateway"}${r.dest_port ? `:${r.dest_port}` : ""}`,
    },
    { id: "proto", header: "Protocol", priority: 3, cell: (r) => protoWord(r.proto) },
    { id: "src", header: "From zone", priority: 3, cell: (r) => r.src ?? "—" },
  ];
  const ruleCols: Array<Column<Entry>> = [
    onCol("rule"),
    { id: "name", header: "Name", wrap: true, cell: (r) => <span className={dim(r)}>{r.name || r.id}</span> },
    { id: "target", header: "Then", cell: (r) => <Policy value={r.target} off={!r.enabled} /> },
    {
      id: "match",
      header: "Traffic",
      priority: 2,
      wrap: true,
      cell: (r) => (
        <span className={r.enabled ? "text-ink-2" : "text-muted"}>
          {r.src === "*" || !r.src ? "Any zone" : r.src} <ArrowRight className="inline h-3 w-3" aria-label="to" /> {r.dest === "*" ? "any zone" : r.dest ? r.dest : "this gateway"}
          <span className="qm-fig ml-2 text-xs">
            {protoWord(r.proto)}
            {r.dest_port ? ` ${r.dest_port}` : ""}
            {r.family && r.family !== "any" ? ` ${r.family}` : ""}
          </span>
        </span>
      ),
      foldText: (r) => `${r.src ?? "any"} to ${r.dest || "this gateway"}, ${protoWord(r.proto)}${r.dest_port ? ` ${r.dest_port}` : ""}`,
    },
  ];
  const zoneCols: Array<Column<Zone>> = [
    { id: "name", header: "Zone", cell: (z) => <span className="font-[550] text-ink">{z.name}</span> },
    { id: "nets", header: "Networks", num: true, priority: 2, wrap: true, cell: (z) => z.networks.join(" ") || "—" },
    { id: "in", header: "To the gateway", cell: (z) => <Policy value={z.input} /> },
    { id: "out", header: "From the gateway", priority: 2, cell: (z) => <Policy value={z.output} />, foldText: (z) => POLICY[z.output]?.[1] ?? z.output },
    { id: "fwd", header: "Through it", priority: 2, cell: (z) => <Policy value={z.forward} />, foldText: (z) => POLICY[z.forward]?.[1] ?? z.forward },
    { id: "nat", header: "Shares one address", priority: 3, cell: (z) => (z.masq ? "Yes (NAT)" : "No") },
  ];
  const addBtn = (label: string, onClick: () => void, disabled = false) => (
    <Button size="sm" disabled={pend.active || disabled} onClick={onClick}>
      <Plus className="h-3.5 w-3.5" aria-hidden /> {label}
    </Button>
  );
  const editBtn = (label: string, onClick: () => void) => (
    <Button variant="ghost" size="sm" aria-label={label} disabled={pend.active} onClick={onClick}>
      Edit
    </Button>
  );

  return (
    <>
      {pend.banner}
      <Tabs
        className="mt-4"
        ariaLabel="Firewall"
        value={tab}
        onChange={setTab}
        options={[
          { id: "forwards", label: "Port forwards", badge: d.redirects.length },
          { id: "rules", label: "Traffic rules", badge: d.rules.length },
          { id: "zones", label: "Zones", badge: d.zones.length },
          { id: "files", label: "Other rules" },
        ]}
      />

      {tab === "forwards" && (
        <Card role="tabpanel">
          <CardHeader
            title="Port forwards"
            subtitle="Send traffic that arrives from outside on a port to a device on the local network."
            action={addBtn("Add a port forward", () => setForm(blankRedirect()))}
          />
          <DataTable
            caption="Port forwards"
            columns={redirectCols}
            rows={d.redirects}
            rowKey={(r) => r.id}
            empty={<EmptyState title="No port forwards" hint="Nothing arriving from outside is passed to a local device." action={addBtn("Add a port forward", () => setForm(blankRedirect()))} />}
            rowActions={(r) => editBtn(`Edit ${r.name ?? r.id}`, () => setForm(fromEntry("redirect", r)))}
          />
        </Card>
      )}

      {tab === "rules" && (
        <Card role="tabpanel">
          <CardHeader title="Traffic rules" subtitle="Exceptions to the zone policies: allow or block specific traffic to the gateway or between zones." action={addBtn("Add a rule", () => setForm(blankRule()))} />
          <DataTable
            caption="Traffic rules"
            columns={ruleCols}
            rows={d.rules}
            rowKey={(r) => r.id}
            empty={<EmptyState title="No traffic rules" hint="Only the zone policies apply." action={addBtn("Add a rule", () => setForm(blankRule()))} />}
            rowActions={(r) => editBtn(`Edit ${r.name ?? r.id}`, () => setForm(fromEntry("rule", r)))}
          />
        </Card>
      )}

      {tab === "zones" && (
        <>
          <Card role="tabpanel">
            <CardHeader title="Zones" subtitle="A zone is a group of networks that share one policy: what may reach the gateway, leave it, or pass through it." />
            <DataTable caption="Firewall zones" columns={zoneCols} rows={d.zones} rowKey={(z) => z.id} rowActions={(z) => editBtn(`Edit the zone ${z.name}`, () => setZoneForm({ ...z }))} />
          </Card>
          <Card>
            <CardHeader
              title="Traffic allowed between zones"
              subtitle="Without an entry here, nothing passes from one zone to another."
              action={addBtn("Add", () => setFwdForm({ src: d.zones[0]?.name ?? "lan", dest: d.zones[1]?.name ?? "wan" }), d.zones.length < 2)}
            />
            {d.forwardings.length === 0 ? (
              <EmptyState title="Nothing passes between zones" />
            ) : (
              <ul className="border-t border-rule">
                {d.forwardings.map((f) => (
                  <li key={f.id} className="flex min-h-[44px] items-center justify-between gap-3 border-b border-rule">
                    <span className="font-[550] text-ink">
                      {f.src} <ArrowRight className="inline h-3.5 w-3.5 text-muted" aria-label="to" /> {f.dest}
                    </span>
                    <Button variant="ghost" destructive size="sm" aria-label={`Remove ${f.src} to ${f.dest}`} disabled={pend.active} onClick={() => delForwarding(f)}>
                      Remove
                    </Button>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </>
      )}

      {tab === "files" && (
        <Card role="tabpanel">
          <CardHeader title="Other rules" subtitle="Rules that the modem's own software and hand-written files add. They are shown here and never changed by this console." />
          {d.includes.length > 0 && (
            <ul className="mb-4 border-t border-rule">
              {d.includes.map((i) => (
                <li key={i.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-rule py-2">
                  <Mono className="text-ink">{i.path}</Mono>
                  <span className="text-xs text-muted">{i.type}</span>
                  {!i.enabled && <Badge variant="warning">Off</Badge>}
                </li>
              ))}
            </ul>
          )}
          {d.hardening.length === 0 ? (
            <EmptyState title="No hand-written rule files" hint="Nothing under /etc/nftables.d or /etc/firewall.user." />
          ) : (
            <div className="border-t border-rule">
              {d.hardening.map((h) => (
                <details key={h.path} className="border-b border-rule">
                  <summary className="flex min-h-[44px] cursor-pointer flex-wrap items-center gap-x-3 py-1.5">
                    <Mono className="text-ink">{h.path}</Mono>
                    <span className="qm-fig text-xs text-muted">{h.size} bytes</span>
                  </summary>
                  <Pre className="mb-3">{h.content || "(empty)"}</Pre>
                  {h.truncated && <p className="mb-3 text-xs text-muted">Only the beginning of the file is shown.</p>}
                </details>
              ))}
            </div>
          )}
        </Card>
      )}

      {form && (
        <EntryForm
          form={form}
          zones={d.zones}
          onChange={setForm}
          onClose={() => setForm(null)}
          onSubmit={submit}
          onDelete={
            form.id
              ? () => {
                  const f = form;
                  setForm(null);
                  const src = (f.kind === "redirect" ? d.redirects : d.rules).find((x) => x.id === f.id);
                  del(f.kind, src ?? { id: f.id!, name: f.v.name });
                }
              : undefined
          }
        />
      )}
      <Modal open={!!zoneForm} onClose={() => setZoneForm(null)} title={`Edit the zone “${zoneForm?.name ?? ""}”`}>
        {zoneForm && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              submitZone();
            }}
          >
            <div className="space-y-4">
              {(
                [
                  ["input", "Traffic to the gateway itself"],
                  ["output", "Traffic from the gateway itself"],
                  ["forward", "Traffic passing through"],
                ] as const
              ).map(([dir, label]) => (
                <StackField key={dir} label={label} htmlFor={`zn-${dir}`}>
                  <Select id={`zn-${dir}`} className="w-full" value={zoneForm[dir]} onChange={(e) => setZoneForm({ ...zoneForm, [dir]: e.target.value })}>
                    <option value="ACCEPT">Allow</option>
                    <option value="REJECT">Refuse (answer the sender)</option>
                    <option value="DROP">Drop (stay silent)</option>
                  </Select>
                </StackField>
              ))}
              <Switch label="Share one address (NAT)" description="Traffic leaving through this zone appears to come from the gateway. Normally on for the internet side." checked={zoneForm.masq} onChange={(b) => setZoneForm({ ...zoneForm, masq: b })} />
              <Switch label="Fit packets to the link (MSS clamping)" description="Avoids stalled connections on links with a smaller packet size, such as cellular." checked={!!zoneForm.mtuFix} onChange={(b) => setZoneForm({ ...zoneForm, mtuFix: b })} />
            </div>
            <Buttons onClose={() => setZoneForm(null)} />
          </form>
        )}
      </Modal>
      <Modal open={!!fwdForm} onClose={() => setFwdForm(null)} title="Let traffic pass between zones">
        {fwdForm && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              submitForwarding();
            }}
          >
            <div className="grid grid-cols-2 gap-3">
              <StackField label="From zone" htmlFor="fwd-src">
                <Select id="fwd-src" className="w-full" value={fwdForm.src} onChange={(e) => setFwdForm({ ...fwdForm, src: e.target.value })}>
                  {d.zones.map((z) => (
                    <option key={z.id} value={z.name}>
                      {z.name}
                    </option>
                  ))}
                </Select>
              </StackField>
              <StackField label="To zone" htmlFor="fwd-dest" error={fwdForm.src === fwdForm.dest ? "Pick two different zones." : undefined}>
                <Select id="fwd-dest" className="w-full" value={fwdForm.dest} onChange={(e) => setFwdForm({ ...fwdForm, dest: e.target.value })}>
                  {d.zones.map((z) => (
                    <option key={z.id} value={z.name}>
                      {z.name}
                    </option>
                  ))}
                </Select>
              </StackField>
            </div>
            <Buttons onClose={() => setFwdForm(null)} disabled={fwdForm.src === fwdForm.dest} />
          </form>
        )}
      </Modal>
      {guard.modal}
    </>
  );
}
