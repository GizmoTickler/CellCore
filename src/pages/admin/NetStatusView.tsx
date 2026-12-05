import { useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { MoreHorizontal, Plus } from "lucide-react";
import { formatBytes, formatDuration } from "../../lib/utils";
import { Badge, Button, Card, CardHeader, Cols, DataTable, EmptyState, Fact, Facts, Input, Menu, Meter, Modal, SegmentedTabs, Select, Skeleton, StateWord, Switch, Tabs, type Column } from "../../components/ui";
import { DialogFooter, LoadError, Mono, StackField, adminSend, useAdmin, useGuarded } from "./shared";

interface Iface {
  name: string;
  up: boolean;
  proto: string;
  device: string;
  l3Device: string;
  uptime: number;
  ipv4: string[];
  ipv6: string[];
  dns: string[];
  rxBytes: number | null;
  txBytes: number | null;
}
interface Route {
  kind: string;
  dst: string;
  via: string | null;
  dev: string | null;
  table: string;
  proto: string | null;
  scope: string | null;
  src: string | null;
  metric: number | null;
  mtu: string | null;
  flags: string[];
}
interface Neighbour {
  address: string;
  dev: string;
  lladdr: string | null;
  state: string;
  router: boolean;
  family: string;
}
interface Conn {
  family: string;
  proto: string;
  state: string | null;
  ttl: number;
  src: string;
  dst: string;
  sport: number | null;
  dport: number | null;
  bytes: number;
  packets: number;
}
interface ConnResp {
  count: number;
  max: number | null;
  byProto: Record<string, number>;
  topTalkers: { address: string; flows: number; bytes: number }[];
  connections: Conn[];
  accounting: boolean;
}

const IFACE_ACTION: Record<"up" | "down" | "renew", { title: string; verb: string; effect: string }> = {
  up: { title: "Bring up", verb: "Bring up", effect: "is started" },
  down: { title: "Take down", verb: "Take down", effect: "is stopped. Everything using it loses its connection" },
  renew: { title: "Renew the address of", verb: "Renew", effect: "asks for its address again. Connections on it may reconnect" },
};

function Interfaces({ guard }: { guard: ReturnType<typeof useGuarded> }) {
  const q = useAdmin<{ interfaces: Iface[] }>("/network/interfaces", { refetchInterval: 10000 });
  const qc = useQueryClient();
  if (q.isLoading) return <Skeleton className="mt-6 h-64" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the interfaces" error={q.error} onRetry={() => q.refetch()} />;
  const list = [...q.data.interfaces].sort((a, b) => Number(b.up) - Number(a.up) || a.name.localeCompare(b.name));

  const act = (name: string, action: "up" | "down" | "renew") =>
    guard.run({
      title: `${IFACE_ACTION[action].title} “${name}”?`,
      body: (
        <p>
          The interface <b className="qm-fig">{name}</b> {IFACE_ACTION[action].effect}.
        </p>
      ),
      confirmLabel: IFACE_ACTION[action].verb,
      tone: action === "down" ? "danger" : "primary",
      action: (confirm) => adminSend("POST", "/network/interfaces/action", { name, action, confirm }),
      success: `${name}: done`,
      onDone: () => {
        void qc.invalidateQueries({ queryKey: ["admin", "/network/interfaces"] });
        void qc.invalidateQueries({ queryKey: ["admin", "/network/routes"] });
      },
    });

  const columns: Array<Column<Iface>> = [
    {
      id: "name",
      header: "Interface",
      cell: (i) => (
        <>
          <span className="qm-fig font-[550] text-ink">{i.name}</span>
          <span className="qm-fig ml-2 text-xs text-muted">{i.l3Device || i.device || ""}</span>
        </>
      ),
    },
    { id: "state", header: "State", cell: (i) => <StateWord tone={i.up ? "good" : "muted"}>{i.up ? "Up" : "Down"}</StateWord> },
    {
      id: "addr",
      header: "Addresses",
      num: true,
      wrap: true,
      priority: 2,
      cell: (i) =>
        i.ipv4.length + i.ipv6.length ? (
          [...i.ipv4, ...i.ipv6].map((a) => (
            <span key={a} className="block">
              {a}
            </span>
          ))
        ) : (
          "—"
        ),
      foldText: (i) => [...i.ipv4, ...i.ipv6].join(", ") || "—",
    },
    { id: "proto", header: "Method", priority: 3, cell: (i) => i.proto },
    { id: "up", header: "Up for", num: true, align: "right", priority: 3, cell: (i) => (i.up ? formatDuration(i.uptime) : "—") },
    { id: "rx", header: "Received", num: true, align: "right", priority: 2, cell: (i) => (i.rxBytes != null ? formatBytes(i.rxBytes, 1) : "—") },
    { id: "tx", header: "Sent", num: true, align: "right", priority: 2, cell: (i) => (i.txBytes != null ? formatBytes(i.txBytes, 1) : "—") },
  ];

  return (
    <Card role="tabpanel">
      <CardHeader title="Interfaces" subtitle="The gateway's network connections, as its network manager (netifd) sees them." meta="Refreshes every 10 s" />
      <DataTable
        caption="Network interfaces"
        columns={columns}
        rows={list}
        rowKey={(i) => i.name}
        empty={<EmptyState title="No interfaces" />}
        rowActions={(i) => {
          const fixed = i.name === "lan" || i.name === "loopback";
          return (
            <span className="inline-flex justify-end">
              <Menu
                label={`Actions for ${i.name}`}
                trigger={<MoreHorizontal className="h-4 w-4" aria-hidden />}
                items={[
                  { label: "Renew the address", onSelect: () => act(i.name, "renew") },
                  ...(i.up ? (fixed ? [] : [{ label: "Take down", danger: true, onSelect: () => act(i.name, "down") }]) : [{ label: "Bring up", onSelect: () => act(i.name, "up") }]),
                ]}
              />
            </span>
          );
        }}
      />
    </Card>
  );
}

function Routes() {
  const q = useAdmin<{ ipv4: Route[]; ipv6: Route[]; rules: string[] }>("/network/routes");
  const [fam, setFam] = useState<"ipv4" | "ipv6">("ipv4");
  const [all, setAll] = useState(false);
  const rows = useMemo(() => (q.data?.[fam] ?? []).filter((r) => all || (r.table !== "local" && r.kind === "unicast")), [q.data, fam, all]);
  const columns: Array<Column<Route>> = [
    {
      id: "dst",
      header: "Destination",
      num: true,
      cell: (r) => (
        <span className="text-ink">
          {r.kind !== "unicast" && <span className="text-muted">{r.kind} </span>}
          {r.dst}
        </span>
      ),
    },
    { id: "via", header: "Via", num: true, cell: (r) => r.via ?? "Direct" },
    {
      id: "dev",
      header: "Interface",
      num: true,
      priority: 2,
      cell: (r) => (
        <>
          {r.dev ?? "—"} {r.flags.includes("linkdown") && <Badge variant="warning">Link down</Badge>}
        </>
      ),
      foldText: (r) => `${r.dev ?? "—"}${r.flags.includes("linkdown") ? " (link down)" : ""}`,
    },
    { id: "table", header: "Table", num: true, priority: 3, cell: (r) => r.table },
    { id: "metric", header: "Metric", num: true, align: "right", priority: 3, cell: (r) => r.metric ?? "—" },
    { id: "src", header: "Source", num: true, priority: 3, cell: (r) => `${r.src ?? "—"}${r.mtu ? ` mtu ${r.mtu}` : ""}` },
  ];
  return (
    <Card>
      <CardHeader
        title="Routes in use"
        subtitle="Where the gateway sends traffic for each destination right now. Metric: lower wins."
        action={
          <SegmentedTabs
            ariaLabel="IP version"
            value={fam}
            onChange={setFam}
            options={[
              { id: "ipv4", label: "IPv4" },
              { id: "ipv6", label: "IPv6" },
            ]}
          />
        }
      />
      {q.isLoading ? (
        <Skeleton className="h-48" />
      ) : q.error ? (
        <LoadError title="Couldn't load the routes" error={q.error} onRetry={() => q.refetch()} />
      ) : (
        <>
          <div className="mb-3 max-w-md">
            <Switch label="Show local and broadcast routes too" checked={all} onChange={setAll} />
          </div>
          <DataTable dense caption="Routes" columns={columns} rows={rows} rowKey={(_, i) => i} empty={<EmptyState title="No routes" hint={fam === "ipv6" ? "The gateway has no IPv6 routes." : undefined} />} />
          {q.data && q.data.rules.length > 0 && (
            <details className="mt-4 border-t border-rule pt-2">
              <summary className="qm-hit cursor-pointer text-xs font-[550] text-ink-2">
                Rules that pick a routing table <span className="qm-fig ml-1 text-muted">{q.data.rules.length}</span>
              </summary>
              <ul className="qm-raw mt-2 max-h-64 overflow-auto" tabIndex={0}>
                {q.data.rules.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}
    </Card>
  );
}

const NEIGH: Record<string, ["good" | "bad" | "muted" | "warn", string]> = {
  REACHABLE: ["good", "Reachable"],
  PERMANENT: ["good", "Permanent"],
  FAILED: ["bad", "Not answering"],
  STALE: ["muted", "Not checked lately"],
  DELAY: ["muted", "Checking"],
  PROBE: ["muted", "Checking"],
  INCOMPLETE: ["warn", "No answer yet"],
};

function Neighbours() {
  const q = useAdmin<{ neighbours: Neighbour[] }>("/network/neighbours", { refetchInterval: 15000 });
  const columns: Array<Column<Neighbour>> = [
    {
      id: "addr",
      header: "Address",
      num: true,
      wrap: true,
      cell: (n) => (
        <span className="text-ink">
          {n.address} {n.router && <Badge variant="info">Router</Badge>}
        </span>
      ),
    },
    { id: "mac", header: "MAC", num: true, priority: 2, cell: (n) => n.lladdr ?? "—" },
    { id: "dev", header: "Interface", num: true, priority: 3, cell: (n) => n.dev },
    {
      id: "state",
      header: "State",
      cell: (n) => {
        const [tone, word] = NEIGH[n.state] ?? ["muted", n.state || "—"];
        return <StateWord tone={tone}>{word}</StateWord>;
      },
    },
  ];
  return (
    <Card role="tabpanel">
      <CardHeader title="Devices next to the gateway" subtitle="Every device the gateway has talked to directly on its networks (the ARP and IPv6 neighbour tables)." meta={q.data ? `${q.data.neighbours.length}` : undefined} />
      {q.isLoading ? (
        <Skeleton className="h-32" />
      ) : q.error || !q.data ? (
        <LoadError title="Couldn't load the devices" error={q.error} onRetry={() => q.refetch()} />
      ) : (
        <DataTable dense caption="Neighbours" columns={columns} rows={q.data.neighbours} rowKey={(n) => `${n.address}-${n.dev}`} empty={<EmptyState title="No devices seen" />} />
      )}
    </Card>
  );
}

function Connections() {
  const q = useAdmin<ConnResp>("/network/connections", { refetchInterval: 10000 });
  if (q.isLoading) return <Skeleton className="mt-6 h-64" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the connections" error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const pct = d.max ? (d.count / d.max) * 100 : null;
  const protos = Object.entries(d.byProto).sort((a, b) => b[1] - a[1]);
  const columns: Array<Column<Conn>> = [
    { id: "proto", header: "Protocol", num: true, width: "80px", cell: (c) => c.proto.toUpperCase() },
    { id: "src", header: "From", num: true, wrap: true, cell: (c) => `${c.src}${c.sport != null ? `:${c.sport}` : ""}` },
    { id: "dst", header: "To", num: true, wrap: true, cell: (c) => `${c.dst}${c.dport != null ? `:${c.dport}` : ""}` },
    { id: "state", header: "State", priority: 3, cell: (c) => (c.state ? c.state.toLowerCase().replace(/_/g, " ") : `${c.ttl} s left`) },
    { id: "bytes", header: "Data", num: true, align: "right", priority: 2, cell: (c) => (d.accounting ? formatBytes(c.bytes, 1) : "—") },
  ];
  return (
    <>
      <Card role="tabpanel">
        <CardHeader title="Connections through the gateway" meta="Refreshes every 10 s" />
        <Facts cols={2} className="lg:!grid-cols-4 lg:[&>div]:!border-b-0 lg:[&>div]:!pb-0">
          <Fact label="Open connections" sub={d.max ? `of ${d.max}` : undefined}>
            <span className={pct && pct > 80 ? "qm-fig text-warn-ink" : "qm-fig"}>{d.count}</span>
          </Fact>
          {protos.slice(0, 3).map(([p, n]) => (
            <Fact key={p} label={p.toUpperCase()}>
              <span className="qm-fig">{n}</span>
            </Fact>
          ))}
        </Facts>
        {pct != null && <Meter className="mt-3" thin pct={pct} tone={pct > 80 ? "warn" : "accent"} label="Share of the connection table in use" />}
      </Card>
      <Cols ratio="wide">
        <div>
          <CardHeader title="Largest connections" subtitle={d.accounting ? `The ${d.connections.length} that moved the most data.` : "Data counting is off on this gateway, so sizes are not shown."} />
          <DataTable dense caption="Active connections" columns={columns} rows={d.connections} rowKey={(_, i) => i} empty={<EmptyState title="No open connections" />} />
        </div>
        <div>
          <CardHeader title="Busiest devices" subtitle={d.accounting ? "By data sent and received." : "By number of connections."} />
          {d.topTalkers.length === 0 ? (
            <EmptyState title="Nothing yet" />
          ) : (
            <ul className="border-t border-rule">
              {d.topTalkers.map((t) => (
                <li key={t.address} className="flex items-baseline justify-between gap-3 border-b border-rule py-1.5">
                  <Mono className="text-ink">{t.address}</Mono>
                  <span className="qm-fig shrink-0 text-xs text-ink-2">
                    {t.flows} conn.{d.accounting ? ` · ${formatBytes(t.bytes, 1)}` : ""}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </Cols>
    </>
  );
}

interface StaticRoute {
  id: string;
  family: "ipv4" | "ipv6";
  interface: string;
  target: string;
  netmask: string | null;
  gateway: string | null;
  metric: number | null;
  table: number | null;
  disabled: boolean;
}

interface StaticRouteForm {
  id?: string;
  family: "ipv4" | "ipv6";
  interface: string;
  target: string;
  netmask: string;
  gateway: string;
  metric: string;
  table: string;
  disabled: boolean;
}

function StaticRoutes({ guard }: { guard: ReturnType<typeof useGuarded> }) {
  const q = useAdmin<{ routes: StaticRoute[] }>("/network/static-routes");
  const ifacesQ = useAdmin<{ interfaces: Iface[] }>("/network/interfaces");
  const qc = useQueryClient();
  const [form, setForm] = useState<StaticRouteForm | null>(null);
  const ifaceNames = useMemo(() => (ifacesQ.data?.interfaces ?? []).map((i) => i.name), [ifacesQ.data]);

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["admin", "/network/static-routes"] });
    void qc.invalidateQueries({ queryKey: ["admin", "/network/routes"] });
  };

  const blank = (): StaticRouteForm => ({
    family: "ipv4",
    interface: ifaceNames[0] ?? "lan",
    target: "",
    netmask: "",
    gateway: "",
    metric: "",
    table: "",
    disabled: false,
  });

  const submit = () => {
    if (!form) return;
    const f = form;
    setForm(null);
    guard.run({
      title: `${f.id ? "Save" : "Add"} the route to ${f.target}?`,
      body: <p>The route is saved in the network settings and applied at once. It stays after a restart.</p>,
      confirmLabel: "Save",
      tone: "primary",
      action: (confirm) =>
        adminSend("POST", "/network/static-route", {
          id: f.id,
          family: f.family,
          interface: f.interface,
          target: f.target,
          netmask: f.family === "ipv4" && f.netmask.trim() ? f.netmask.trim() : null,
          gateway: f.gateway.trim() || null,
          metric: f.metric.trim() ? Number(f.metric.trim()) : null,
          table: f.table.trim() ? Number(f.table.trim()) : null,
          disabled: f.disabled,
          confirm,
        }),
      success: "Route saved",
      onDone: refresh,
    });
  };

  const del = (r: { id: string; target: string }) =>
    guard.run({
      title: `Delete the route to ${r.target}?`,
      body: <p>The route is removed from the network settings and stops applying at once.</p>,
      confirmLabel: "Delete",
      action: (confirm) => adminSend("DELETE", "/network/static-route", { id: r.id, confirm }),
      success: "Route deleted",
      onDone: refresh,
    });

  const columns: Array<Column<StaticRoute>> = [
    {
      id: "target",
      header: "Destination",
      num: true,
      wrap: true,
      cell: (r) => (
        <span className={r.disabled ? "text-muted" : "text-ink"}>
          {r.target}
          {r.netmask ? ` / ${r.netmask}` : ""}
          {r.disabled && <Badge className="ml-2">Off</Badge>}
        </span>
      ),
    },
    { id: "gw", header: "Via", num: true, cell: (r) => r.gateway ?? "Direct" },
    { id: "if", header: "Interface", num: true, priority: 2, cell: (r) => r.interface },
    { id: "metric", header: "Metric", num: true, align: "right", priority: 3, cell: (r) => r.metric ?? "—" },
    { id: "table", header: "Table", num: true, align: "right", priority: 3, cell: (r) => r.table ?? "Main" },
  ];

  return (
    <Card role="tabpanel">
      <CardHeader
        title="Your routes"
        subtitle="Routes you add (static routes). They are kept across restarts."
        action={
          <Button size="sm" onClick={() => setForm(blank())}>
            <Plus className="h-3.5 w-3.5" aria-hidden /> Add a route
          </Button>
        }
      />
      {q.isLoading ? (
        <Skeleton className="h-36" />
      ) : q.error || !q.data ? (
        <LoadError title="Couldn't load your routes" error={q.error} onRetry={() => q.refetch()} />
      ) : (
        <DataTable
          caption="Static routes"
          columns={columns}
          rows={q.data.routes}
          rowKey={(r) => r.id}
          empty={<EmptyState title="No routes of your own" hint="The gateway uses only the routes its connections set up." />}
          rowActions={(r) => (
            <Button
              variant="ghost"
              size="sm"
              aria-label={`Edit the route to ${r.target}`}
              onClick={() =>
                setForm({
                  id: r.id,
                  family: r.family,
                  interface: r.interface,
                  target: r.target,
                  netmask: r.netmask ?? "",
                  gateway: r.gateway ?? "",
                  metric: r.metric != null ? String(r.metric) : "",
                  table: r.table != null ? String(r.table) : "",
                  disabled: r.disabled,
                })
              }
            >
              Edit
            </Button>
          )}
        />
      )}
      <Modal open={!!form} onClose={() => setForm(null)} title={form?.id ? "Edit the route" : "Add a route"}>
        {form && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
          >
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <StackField label="IP version" htmlFor="sr-fam">
                  <Select id="sr-fam" className="w-full" value={form.family} disabled={!!form.id} onChange={(e) => setForm({ ...form, family: e.target.value as "ipv4" | "ipv6" })}>
                    <option value="ipv4">IPv4</option>
                    <option value="ipv6">IPv6</option>
                  </Select>
                </StackField>
                <StackField label="Out through" htmlFor="sr-iface">
                  {ifaceNames.length > 0 ? (
                    <Select id="sr-iface" className="w-full" value={form.interface} onChange={(e) => setForm({ ...form, interface: e.target.value })}>
                      {!ifaceNames.includes(form.interface) && <option value={form.interface}>{form.interface}</option>}
                      {ifaceNames.map((n) => (
                        <option key={n} value={n}>
                          {n}
                        </option>
                      ))}
                    </Select>
                  ) : (
                    <Input id="sr-iface" className="w-full font-mono" value={form.interface} onChange={(e) => setForm({ ...form, interface: e.target.value })} required />
                  )}
                </StackField>
              </div>
              <StackField label="Destination" htmlFor="sr-tgt" hint={form.family === "ipv4" ? "A network such as 10.20.0.0/16" : "A network such as fd00:1::/64"}>
                <Input id="sr-tgt" className="w-full font-mono" value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })} required autoFocus autoCapitalize="off" spellCheck={false} />
              </StackField>
              <StackField label="Via" htmlFor="sr-gw" hint="The next router's address. Blank if the destination is directly on the interface.">
                <Input id="sr-gw" className="w-full font-mono" value={form.gateway} onChange={(e) => setForm({ ...form, gateway: e.target.value })} autoCapitalize="off" spellCheck={false} />
              </StackField>
              <div className="grid grid-cols-3 gap-3">
                {form.family === "ipv4" && (
                  <StackField label="Netmask" htmlFor="sr-nm" hint="Only without /16.">
                    <Input id="sr-nm" className="w-full font-mono" value={form.netmask} onChange={(e) => setForm({ ...form, netmask: e.target.value })} />
                  </StackField>
                )}
                <StackField label="Metric" htmlFor="sr-met" hint="Lower wins.">
                  <Input id="sr-met" className="w-full font-mono" inputMode="numeric" value={form.metric} onChange={(e) => setForm({ ...form, metric: e.target.value })} />
                </StackField>
                <StackField label="Table" htmlFor="sr-tbl" hint="Blank: main.">
                  <Input id="sr-tbl" className="w-full font-mono" inputMode="numeric" value={form.table} onChange={(e) => setForm({ ...form, table: e.target.value })} />
                </StackField>
              </div>
              <Switch label="On" description="A route that is off is kept but not used." checked={!form.disabled} onChange={(b) => setForm({ ...form, disabled: !b })} />
            </div>
            <DialogFooter className={form.id ? "lg:justify-between" : undefined}>
              {form.id && (
                <Button
                  variant="danger"
                  onClick={() => {
                    const f = form;
                    setForm(null);
                    del({ id: f.id!, target: f.target });
                  }}
                >
                  Delete
                </Button>
              )}
              <div className="flex flex-col-reverse gap-2 lg:flex-row [&>.qm-btn]:max-lg:w-full">
                <Button onClick={() => setForm(null)}>Cancel</Button>
                <Button type="submit" variant="primary" disabled={!form.target.trim()}>
                  Review
                </Button>
              </div>
            </DialogFooter>
          </form>
        )}
      </Modal>
    </Card>
  );
}

type NetTab = "interfaces" | "routes" | "neighbours" | "connections";

export function NetStatusView() {
  const guard = useGuarded();
  const [tab, setTab] = useState<NetTab>("interfaces");
  return (
    <>
      <Tabs
        className="mt-4"
        ariaLabel="Routes and connections"
        value={tab}
        onChange={setTab}
        options={[
          { id: "interfaces", label: "Interfaces" },
          { id: "routes", label: "Routes" },
          { id: "neighbours", label: "Nearby devices" },
          { id: "connections", label: "Connections" },
        ]}
      />
      {tab === "interfaces" && <Interfaces guard={guard} />}
      {tab === "routes" && (
        <>
          <StaticRoutes guard={guard} />
          <Routes />
        </>
      )}
      {tab === "neighbours" && <Neighbours />}
      {tab === "connections" && <Connections />}
      {guard.modal}
    </>
  );
}
