import { useMemo, useState } from "react";
import type { NetRoute, NetRoutesResponse } from "@/lib/api";
import { formatBytes, formatDuration, formatPercent, NO_DATA } from "@/lib/format";
import { CopyButton } from "@/components/ui";
import { MetricTile, StatusPill, type PillTone } from "@/components/shell/OrbitalPrimitives";
import type { ConntrackEntry, ConntrackView } from "@/types/cellcore";
import { Disclosure, Panel, Rows, SelectField, TextField } from "./form";

type View = "routes" | "neighbours" | "conntrack";

export interface NeighbourRow {
  address: string;
  lladdr?: string | null;
  dev?: string | null;
  state?: string | null;
  family?: string | null;
}

interface Line {
  text: string;
  sub?: string;
  tag: string;
  tone: PillTone;
  copy: string;
}

function routeLine(r: NetRoute, fam: "IPv4" | "IPv6"): Line {
  const text = [r.kind && r.kind !== "unicast" ? r.kind : "", r.dst, r.via && `via ${r.via}`, r.dev && `dev ${r.dev}`].filter(Boolean).join(" ");
  const sub = [r.table && r.table !== "main" && `table ${r.table}`, r.proto && `from ${r.proto}`, r.metric != null && `metric ${r.metric}`, r.src && `source ${r.src}`, r.mtu && `MTU ${r.mtu}`].filter(Boolean).join(", ");
  return { text, sub, tag: fam, tone: fam === "IPv6" ? "accent" : "neutral", copy: [text, r.table && r.table !== "main" ? `table ${r.table}` : "", r.metric != null ? `metric ${r.metric}` : ""].filter(Boolean).join(" ") };
}

function neighbourLine(n: NeighbourRow): Line {
  return {
    text: n.address,
    sub: `${n.lladdr || NO_DATA} on ${n.dev || NO_DATA}`,
    tag: n.state || NO_DATA,
    tone: n.state === "REACHABLE" ? "good" : "neutral",
    copy: `${n.address} dev ${n.dev ?? ""} lladdr ${n.lladdr ?? ""} ${n.state ?? ""}`.trim(),
  };
}

function flowLine(c: ConntrackEntry, accounting: boolean): Line {
  const end = (ip: string, port: number | null) => (port == null ? ip : ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`);
  const text = `${end(c.src, c.sport)} to ${end(c.dst, c.dport)}`;
  return {
    text,
    sub: [c.state, accounting ? formatBytes(c.bytes) : null, `expires in ${formatDuration(c.ttl)}`].filter(Boolean).join(", "),
    tag: c.proto,
    tone: "neutral",
    copy: `${c.proto} ${c.state ?? "-"} ${text}`,
  };
}

const SHOWN = 150;

/** Kernel routes, neighbours and tracked connections, one searchable list at a time. */
export function NetTables({ routes, neighbours, conntrack }: { routes: NetRoutesResponse | undefined; neighbours: NeighbourRow[] | undefined; conntrack: ConntrackView | undefined }) {
  const [view, setView] = useState<View>("routes");
  const [family, setFamily] = useState("all");
  const [query, setQuery] = useState("");

  const lines = useMemo<Line[] | null>(() => {
    if (view === "routes") {
      if (!routes) return null;
      return [
        ...(family === "ipv6" ? [] : routes.ipv4.map((r) => routeLine(r, "IPv4"))),
        ...(family === "ipv4" ? [] : routes.ipv6.map((r) => routeLine(r, "IPv6"))),
      ];
    }
    if (view === "neighbours") return neighbours?.map(neighbourLine) ?? null;
    return conntrack?.connections.map((c) => flowLine(c, conntrack.accounting)) ?? null;
  }, [view, family, routes, neighbours, conntrack]);

  const q = query.trim().toLowerCase();
  const found = (lines ?? []).filter((l) => !q || `${l.text} ${l.sub ?? ""} ${l.tag}`.toLowerCase().includes(q));

  return (
    <>
      {conntrack && <ConntrackSummary data={conntrack} />}
      <Panel title="Look up" aside={found.length > 0 && <CopyButton value={found.map((l) => l.copy).join("\n")} label="Copy list" />}>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <SelectField
            label="Show"
            value={view}
            onChange={(v) => setView(v as View)}
            options={[
              ["routes", `Kernel routes (${routes ? routes.ipv4.length + routes.ipv6.length : NO_DATA})`],
              ["neighbours", `Neighbours (${neighbours?.length ?? NO_DATA})`],
              ["conntrack", `Connections (${conntrack?.connections.length ?? NO_DATA})`],
            ]}
          />
          {view === "routes" && <SelectField label="Address family" value={family} onChange={setFamily} options={[["all", "IPv4 and IPv6"], ["ipv4", "IPv4"], ["ipv6", "IPv6"]]} />}
          <TextField className={view === "routes" ? "sm:col-span-2" : ""} label="Filter" value={query} onChange={setQuery} placeholder="Address, interface or state" />
        </div>
        {!lines ? (
          <p className="text-muted">Not loaded.</p>
        ) : found.length === 0 ? (
          <p className="text-muted">{lines.length ? "Nothing matches." : "Empty."}</p>
        ) : (
          <ul className="max-h-80 space-y-1 overflow-y-auto" tabIndex={0} aria-label="Results">
            {found.slice(0, SHOWN).map((l, i) => (
              <li key={`${l.copy}-${i}`} className="flex items-start justify-between gap-2 rounded-lg border border-rule bg-raised/70 px-2.5 py-1.5">
                <div className="min-w-0 font-mono text-[11px]">
                  <div className="break-all text-ink">{l.text}</div>
                  {l.sub && <div className="break-all text-muted">{l.sub}</div>}
                </div>
                <StatusPill tone={l.tone} mono className="shrink-0">{l.tag}</StatusPill>
              </li>
            ))}
          </ul>
        )}
        {found.length > SHOWN && <p className="text-muted">Showing {SHOWN} of {found.length}. Filter to narrow it down.</p>}
      </Panel>
    </>
  );
}

function ConntrackSummary({ data }: { data: ConntrackView }) {
  const pct = data.max ? (data.count / data.max) * 100 : null;
  const protos = Object.entries(data.byProto).sort((a, b) => b[1] - a[1]);
  return (
    <Panel title="Tracked connections">
      <div className="grid grid-cols-2 gap-2.5">
        <MetricTile label="Now" value={data.count.toLocaleString("en-US")} hint={pct == null ? undefined : `${formatPercent(pct, pct < 10 ? 1 : 0)} of the table`} tone={pct != null && pct >= 80 ? "warn" : "neutral"} />
        <MetricTile label="Table size" value={data.max?.toLocaleString("en-US") ?? NO_DATA} hint="Most the kernel tracks" />
      </div>
      {data.truncated && <p className="rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-warn-ink">The table was too large to read in full, so the figures below cover only the first {data.parsed.toLocaleString("en-US")} connections.</p>}
      <Disclosure title="By protocol and busiest devices">
        <Rows items={protos.length ? protos.map(([p, n]) => [p, n.toLocaleString("en-US")] as const) : [["Protocols", null]]} />
        <div className="border-t border-rule pt-2">
          <div className="mb-1.5 text-muted">Busiest source addresses</div>
          <Rows items={data.topTalkers.length ? data.topTalkers.map((t) => [t.address, `${data.accounting ? formatBytes(t.bytes) : NO_DATA}, ${t.flows} open`] as const) : [["Addresses", null]]} />
          {!data.accounting && <p className="mt-1.5 text-[11px] text-muted">The kernel does not count bytes per connection, so only the number of connections is known.</p>}
        </div>
      </Disclosure>
    </Panel>
  );
}
