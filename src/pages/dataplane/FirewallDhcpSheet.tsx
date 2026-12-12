import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Search, Trash2 } from "lucide-react";
import {
  deleteLanStaticRoute,
  getDataplaneLan,
  getNetConnections,
  getNetInterfaces,
  getNetNeighbours,
  getNetRoutes,
  runNetInterfaceAction,
  upsertLanStaticRoute,
  type NetRoute,
} from "@/lib/api";
import { formatBytes, NO_DATA } from "@/lib/format";
import { CopyButton, InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";
import { FirewallPanel } from "./FirewallPanel";
import { LanDhcpPanel } from "./LanDhcpPanel";

export type FirewallDhcpTab = "firewall" | "dhcp" | "net";
type NetTableView = "routes" | "neighbours" | "conntrack";
type RouteFamily = "all" | "ipv4" | "ipv6";
type Rec = Record<string, unknown>;
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);
const PROTECTED_DOWN_IFACES = new Set(["lan", "br-lan", "eth0", "lo", "loopback"]);

function formatRouteLine(r: NetRoute, family: "v4" | "v6"): string {
  const parts = [`[${family}]`, r.dst];
  if (r.via) parts.push(`via ${r.via}`);
  if (r.dev) parts.push(`dev ${r.dev}`);
  if (r.table && r.table !== "main") parts.push(`table ${r.table}`);
  if (r.proto) parts.push(`proto ${r.proto}`);
  if (r.metric != null) parts.push(`metric ${r.metric}`);
  return parts.join(" ");
}

export function FirewallDhcpSheet({
  open,
  initialTab,
  onClose,
}: {
  open: boolean;
  initialTab: FirewallDhcpTab;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [tab, setTab] = useState<FirewallDhcpTab>(initialTab);
  const [busy, setBusy] = useState<string | null>(null);

  const [rtName, setRtName] = useState("");
  const [rtTarget, setRtTarget] = useState("");
  const [rtGw, setRtGw] = useState("");
  const [rtIface, setRtIface] = useState("br-lan");

  const [netView, setNetView] = useState<NetTableView>("routes");
  const [routeFamily, setRouteFamily] = useState<RouteFamily>("all");
  const [tableQuery, setTableQuery] = useState("");

  useEffect(() => {
    if (open) setTab(initialTab);
  }, [open, initialTab]);

  const lanQ = useQuery({ queryKey: ["dataplane-lan"], queryFn: getDataplaneLan, enabled: open && tab === "net" });
  const ifQ = useQuery({ queryKey: ["net-if"], queryFn: () => getNetInterfaces(), enabled: open && tab === "net" });
  const rtQ = useQuery({ queryKey: ["net-rt"], queryFn: () => getNetRoutes(), enabled: open && tab === "net" });
  const nbQ = useQuery({ queryKey: ["net-nb"], queryFn: () => getNetNeighbours<Rec>(), enabled: open && tab === "net" });
  const cnQ = useQuery({ queryKey: ["net-cn"], queryFn: () => getNetConnections<Rec>(), enabled: open && tab === "net" });

  const v4Routes = rtQ.data?.ipv4 ?? [];
  const v6Routes = rtQ.data?.ipv6 ?? [];
  const totalKernelRoutes = v4Routes.length + v6Routes.length;
  const neighbours = arr(nbQ.data?.neighbours);
  const connections = arr(cnQ.data?.connections);

  const filteredRoutes = useMemo(() => {
    const tagged = [
      ...(routeFamily !== "ipv6" ? v4Routes.map((r) => ({ fam: "v4" as const, r })) : []),
      ...(routeFamily !== "ipv4" ? v6Routes.map((r) => ({ fam: "v6" as const, r })) : []),
    ];
    const q = tableQuery.trim().toLowerCase();
    if (!q) return tagged;
    return tagged.filter(({ fam, r }) => formatRouteLine(r, fam).toLowerCase().includes(q));
  }, [v4Routes, v6Routes, routeFamily, tableQuery]);

  const filteredNeighbours = useMemo(() => {
    const q = tableQuery.trim().toLowerCase();
    if (!q) return neighbours;
    return neighbours.filter((n) =>
      [s(n.address), s(n.lladdr), s(n.dev), s(n.state), s(n.family)].join(" ").toLowerCase().includes(q)
    );
  }, [neighbours, tableQuery]);

  const filteredConnections = useMemo(() => {
    const q = tableQuery.trim().toLowerCase();
    if (!q) return connections;
    return connections.filter((c) =>
      [s(c.proto), s(c.state), s(c.src), s(c.sport), s(c.dst), s(c.dport), s(c.replySrc), s(c.family)]
        .join(" ")
        .toLowerCase()
        .includes(q)
    );
  }, [connections, tableQuery]);

  const copyAllActive = useMemo(() => {
    if (netView === "routes") return filteredRoutes.map(({ fam, r }) => formatRouteLine(r, fam)).join("\n");
    if (netView === "neighbours") {
      return filteredNeighbours
        .map((n) => `${s(n.address)} dev ${s(n.dev)} lladdr ${s(n.lladdr, NO_DATA)} ${s(n.state)}`.trim())
        .join("\n");
    }
    return filteredConnections
      .map((c) => {
        const src = c.sport != null ? `${s(c.src)}:${s(c.sport)}` : s(c.src);
        const dst = c.dport != null ? `${s(c.dst)}:${s(c.dport)}` : s(c.dst);
        return `${s(c.proto)} ${s(c.state, "-")} ${src} -> ${dst} bytes=${s(c.bytes, "0")}`;
      })
      .join("\n");
  }, [netView, filteredRoutes, filteredNeighbours, filteredConnections]);

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string, keys: string[][]) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      for (const k of keys) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      push("Operation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  return (
    <InspectorSheet
      open={open}
      onClose={onClose}
      title="Pure-Rust Firewall, DHCP & Kernel Netstat"
      subtitle="Atomic nftables, embedded RFC 2131 DHCPv4, Dynamic-MAC IPPT & netlink routes"
      widthClass="md:w-[580px] lg:w-[680px]"
    >
      <div className="mb-4 flex gap-1.5 rounded-xl border border-rule bg-fill/60 p-1">
        {(
          [
            ["firewall", "Atomic nftables"],
            ["dhcp", "DHCPv4 & IPPT"],
            ["net", "Routes & Netstat"],
          ] as const
        ).map(([k, lbl]) => (
          <button
            key={k}
            type="button"
            onClick={() => setTab(k)}
            className={`og-btn og-btn-sm flex-1 ${tab === k ? "og-btn-primary" : "og-btn-ghost"}`}
          >
            {lbl}
          </button>
        ))}
      </div>

      {tab === "firewall" && <FirewallPanel />}
      {tab === "dhcp" && <LanDhcpPanel />}

      {tab === "net" && (
        <div className="space-y-4 text-xs">
          <QueryErrorBanner
            title="Netstat unavailable"
            error={ifQ.error ?? rtQ.error ?? lanQ.error ?? nbQ.error ?? cnQ.error}
            onRetry={() => {
              void ifQ.refetch();
              void rtQ.refetch();
              void lanQ.refetch();
              void nbQ.refetch();
              void cnQ.refetch();
            }}
          />

          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="font-semibold text-ink">Static Routes ({lanQ.data?.config.staticRoutes.length ?? 0})</div>
            <div className="grid grid-cols-4 gap-1.5">
              <input value={rtName} onChange={(e) => setRtName(e.target.value)} placeholder="Label" className="og-input" />
              <input value={rtTarget} onChange={(e) => setRtTarget(e.target.value)} placeholder="10.20.0.0/16" className="og-input font-mono" />
              <input value={rtGw} onChange={(e) => setRtGw(e.target.value)} placeholder="192.168.1.2" className="og-input font-mono" />
              <input value={rtIface} onChange={(e) => setRtIface(e.target.value)} placeholder="br-lan" className="og-input font-mono" />
            </div>
            <div className="flex justify-end gap-1.5">
              <button
                type="button"
                disabled={busy != null || !rtTarget.trim()}
                onClick={() =>
                  void act(
                    "add-lan-rt",
                    async () => {
                      await upsertLanStaticRoute({
                        id: `rt-${Date.now()}`,
                        name: rtName.trim() || rtTarget.trim(),
                        target: rtTarget.trim(),
                        gateway: rtGw.trim() || null,
                        interface: rtIface.trim() || null,
                        enabled: true,
                      });
                    },
                    "Static route saved and applied",
                    [["dataplane-lan"], ["net-rt"]]
                  ).then(() => { setRtName(""); setRtTarget(""); setRtGw(""); })
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden /> Add Route
              </button>
            </div>
            {(lanQ.data?.config.staticRoutes ?? []).map((r) => (
              <div key={r.id} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5 font-mono">
                <span className="truncate text-ink">{r.name || r.id}: {r.target} via {r.gateway || r.interface || "direct"}</span>
                <button type="button" disabled={busy != null} onClick={() => void act(`del-rt-${r.id}`, () => deleteLanStaticRoute(r.id), "Static route deleted", [["dataplane-lan"], ["net-rt"]])} className="og-btn og-btn-ghost og-btn-sm text-bad-ink">
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>

          <div className="space-y-1.5">
            <div className="font-semibold text-ink">Interfaces ({ifQ.data?.interfaces.length ?? 0})</div>
            <div className="max-h-48 space-y-1.5 overflow-y-auto">
              {(ifQ.data?.interfaces ?? []).map((i) => {
                const name = i.name || i.device;
                return (
                  <div key={name} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5">
                    <span className="font-mono text-ink">
                      {name} <StatusPill tone={i.up ? "good" : "neutral"}>{i.up ? "UP" : "DOWN"}</StatusPill>
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={busy != null}
                        onClick={() =>
                          void act(
                            `if-${name}`,
                            () => runNetInterfaceAction({ name, action: i.up ? "renew" : "up" }),
                            i.up ? `Renewed ${name}` : `Brought up ${name}`,
                            [["net-if"], ["net-rt"]]
                          )
                        }
                        className="og-btn og-btn-sm"
                      >
                        {i.up ? "Renew" : "Up"}
                      </button>
                      {i.up && !PROTECTED_DOWN_IFACES.has(name) && (
                        <button
                          type="button"
                          disabled={busy != null}
                          onClick={() =>
                            void act(
                              `if-down-${name}`,
                              () => runNetInterfaceAction({ name, action: "down" }),
                              `Brought down ${name}`,
                              [["net-if"], ["net-rt"]]
                            )
                          }
                          className="og-btn og-btn-ghost og-btn-sm text-bad-ink"
                        >
                          Down
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-3 gap-2">
            {(
              [
                ["routes", "Kernel Routes", totalKernelRoutes, `${v4Routes.length} v4 · ${v6Routes.length} v6`],
                ["neighbours", "ARP / NDP", neighbours.length, "Neighbours"],
                ["conntrack", "Conntrack", connections.length, "Active flows"],
              ] as const
            ).map(([id, title, count, sub]) => (
              <button
                key={id}
                type="button"
                onClick={() => setNetView(id)}
                className={`rounded-xl border p-2.5 text-left transition ${
                  netView === id ? "border-accent bg-accent-soft/40" : "border-rule bg-fill/40 hover:border-rule-strong"
                }`}
              >
                <div className="text-muted">{title}</div>
                <div className="tabular font-mono text-base font-semibold text-ink">{count}</div>
                <div className="tabular font-mono text-[10px] text-muted">{sub}</div>
              </button>
            ))}
          </div>

          <div className="space-y-2 rounded-xl border border-rule bg-fill/35 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <span className="font-semibold text-ink">
                  {netView === "routes"
                    ? `Kernel Routes (${filteredRoutes.length})`
                    : netView === "neighbours"
                      ? `ARP / NDP Neighbours (${filteredNeighbours.length})`
                      : `Conntrack Flows (${filteredConnections.length})`}
                </span>
                {netView === "routes" && (
                  <div className="flex gap-1">
                    {(["all", "ipv4", "ipv6"] as const).map((fam) => (
                      <button
                        key={fam}
                        type="button"
                        onClick={() => setRouteFamily(fam)}
                        className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                          routeFamily === fam ? "border-accent bg-accent-soft text-accent-ink" : "border-rule text-muted"
                        }`}
                      >
                        {fam}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              {copyAllActive && <CopyButton value={copyAllActive} label="Copy Filtered" />}
            </div>

            <div className="relative flex items-center">
              <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-muted" aria-hidden />
              <input
                value={tableQuery}
                onChange={(e) => setTableQuery(e.target.value)}
                placeholder={
                  netView === "routes"
                    ? "Filter routes by CIDR, gateway, interface, table…"
                    : netView === "neighbours"
                      ? "Filter neighbours by IP, MAC, interface, state…"
                      : "Filter conntrack by proto, IP, port, state…"
                }
                className="og-input pl-8 font-mono text-xs"
              />
            </div>

            <div className="max-h-72 space-y-1 overflow-y-auto">
              {netView === "routes" &&
                (filteredRoutes.length === 0 ? (
                  <div className="p-3 text-center text-muted">No matching routes.</div>
                ) : (
                  filteredRoutes.map(({ fam, r }, idx) => {
                    const line = formatRouteLine(r, fam);
                    return (
                      <div key={`${fam}-${r.dst}-${r.dev ?? ""}-${idx}`} className="flex items-center justify-between gap-2 rounded-lg border border-rule bg-raised/70 px-2.5 py-1.5 font-mono text-[11px]">
                        <div className="min-w-0 truncate text-ink" title={line}>
                          <StatusPill tone={fam === "v6" ? "accent" : "neutral"} mono>{fam}</StatusPill>{" "}
                          <span>{r.dst}</span>
                          {r.via && <span className="text-muted"> via {r.via}</span>}
                          {r.dev && <span className="text-ink-2"> dev {r.dev}</span>}
                          {r.table && r.table !== "main" && <span className="text-muted"> [{r.table}]</span>}
                          {r.metric != null && <span className="text-muted"> m={r.metric}</span>}
                        </div>
                        <CopyButton value={line} label="Copy" />
                      </div>
                    );
                  })
                ))}

              {netView === "neighbours" &&
                (filteredNeighbours.length === 0 ? (
                  <div className="p-3 text-center text-muted">No matching neighbours.</div>
                ) : (
                  filteredNeighbours.map((n, idx) => {
                    const line = `${s(n.address)} dev ${s(n.dev)} lladdr ${s(n.lladdr, NO_DATA)} ${s(n.state)}`.trim();
                    return (
                      <div key={`${s(n.address)}-${idx}`} className="flex items-center justify-between gap-2 rounded-lg border border-rule bg-raised/70 px-2.5 py-1.5 font-mono text-[11px]">
                        <div className="min-w-0 truncate text-ink" title={line}>
                          <span>{s(n.address)}</span>
                          <span className="text-muted"> · {s(n.lladdr, NO_DATA)}</span>
                          <span className="text-ink-2"> · {s(n.dev)}</span>
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          <StatusPill tone={s(n.state) === "REACHABLE" ? "good" : "neutral"} mono>{s(n.state, "N/A")}</StatusPill>
                          <CopyButton value={line} label="Copy" />
                        </div>
                      </div>
                    );
                  })
                ))}

              {netView === "conntrack" &&
                (filteredConnections.length === 0 ? (
                  <div className="p-3 text-center text-muted">No matching conntrack flows.</div>
                ) : (
                  filteredConnections.map((c, idx) => {
                    const src = c.sport != null ? `${s(c.src)}:${s(c.sport)}` : s(c.src);
                    const dst = c.dport != null ? `${s(c.dst)}:${s(c.dport)}` : s(c.dst);
                    const line = `${s(c.proto)} ${s(c.state, "-")} ${src} -> ${dst} bytes=${s(c.bytes, "0")}`;
                    return (
                      <div key={idx} className="flex items-center justify-between gap-2 rounded-lg border border-rule bg-raised/70 px-2.5 py-1.5 font-mono text-[11px]">
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-ink" title={line}>
                            <span className="uppercase text-accent">{s(c.proto)}</span> {src} → {dst}
                          </div>
                          <div className="tabular text-[10px] text-muted">
                            {s(c.state, "STATELESS")} · {formatBytes(Number(c.bytes ?? 0))} · ttl {s(c.ttl, "0")}s
                          </div>
                        </div>
                        <CopyButton value={line} label="Copy" />
                      </div>
                    );
                  })
                ))}
            </div>
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
