import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import {
  deleteLanStaticRoute,
  deleteNetStaticRoute,
  getDataplaneLan,
  getNetConnections,
  getNetInterfaces,
  getNetNeighbours,
  getNetRoutes,
  getNetStaticRoutes,
  runNetInterfaceAction,
  saveNetStaticRoute,
  upsertLanStaticRoute,
} from "@/lib/api";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";
import { FirewallPanel } from "./FirewallPanel";
import { LanDhcpPanel } from "./LanDhcpPanel";

export type FirewallDhcpTab = "firewall" | "dhcp" | "net";
type Rec = Record<string, unknown>;
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const str = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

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
  const push = useToastStore((s) => s.push);
  const [tab, setTab] = useState<FirewallDhcpTab>(initialTab);
  const [busy, setBusy] = useState<string | null>(null);

  const [rtName, setRtName] = useState("");
  const [rtTarget, setRtTarget] = useState("");
  const [rtGw, setRtGw] = useState("");
  const [rtIface, setRtIface] = useState("br-lan");

  useEffect(() => {
    if (open) setTab(initialTab);
  }, [open, initialTab]);

  const lanQ = useQuery({ queryKey: ["dataplane-lan"], queryFn: getDataplaneLan, enabled: open && tab === "net" });
  const ifQ = useQuery({ queryKey: ["net-if"], queryFn: () => getNetInterfaces<Rec>(), enabled: open && tab === "net" });
  const rtQ = useQuery({ queryKey: ["net-rt"], queryFn: () => getNetRoutes<Rec>(), enabled: open && tab === "net" });
  const srtQ = useQuery({ queryKey: ["net-srt"], queryFn: () => getNetStaticRoutes<Rec>(), enabled: open && tab === "net" });
  const nbQ = useQuery({ queryKey: ["net-nb"], queryFn: () => getNetNeighbours<Rec>(), enabled: open && tab === "net" });
  const cnQ = useQuery({ queryKey: ["net-cn"], queryFn: () => getNetConnections<Rec>(), enabled: open && tab === "net" });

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
      widthClass="md:w-[580px] lg:w-[660px]"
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
          <QueryErrorBanner title="Netstat unavailable" error={ifQ.error ?? rtQ.error ?? lanQ.error} onRetry={() => { void ifQ.refetch(); void rtQ.refetch(); void lanQ.refetch(); }} />

          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="font-semibold text-ink">LAN Static Routes ({lanQ.data?.config.staticRoutes.length ?? 0})</div>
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
                    "Static route added",
                    [["dataplane-lan"], ["net-srt"], ["net-rt"]]
                  ).then(() => { setRtName(""); setRtTarget(""); setRtGw(""); })
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden /> Add Route
              </button>
              <button
                type="button"
                disabled={busy != null || !rtTarget.trim()}
                onClick={() =>
                  void act(
                    "sync-net-rt",
                    () => saveNetStaticRoute({ target: rtTarget.trim(), gateway: rtGw.trim(), interface: rtIface.trim() }),
                    "Kernel route synced",
                    [["net-srt"], ["net-rt"]]
                  )
                }
                className="og-btn og-btn-sm"
              >
                Sync Kernel
              </button>
            </div>
            {(lanQ.data?.config.staticRoutes ?? []).map((r) => (
              <div key={r.id} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5 font-mono">
                <span className="truncate text-ink">{r.name || r.id}: {r.target} via {r.gateway || r.interface || "direct"}</span>
                <button type="button" disabled={busy != null} onClick={() => void act(`del-rt-${r.id}`, () => deleteLanStaticRoute(r.id), "Static route deleted", [["dataplane-lan"], ["net-srt"], ["net-rt"]])} className="og-btn og-btn-ghost og-btn-sm text-bad-ink">
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
            {arr(srtQ.data?.routes).filter((r) => !(lanQ.data?.config.staticRoutes ?? []).some((lr) => lr.id === str(r.id))).map((r, i) => (
              <div key={str(r.id || i)} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5 font-mono">
                <span className="truncate text-ink-2">{str(r.target)} via {str(r.gateway || r.interface)}</span>
                <button type="button" disabled={busy != null} onClick={() => void act(`del-nsrt-${i}`, () => deleteNetStaticRoute({ id: r.id, target: r.target }), "Static route removed", [["net-srt"], ["net-rt"]])} className="og-btn og-btn-ghost og-btn-sm text-bad-ink">
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>

          <div className="space-y-1.5">
            <div className="font-semibold text-ink">Interfaces ({arr(ifQ.data?.interfaces).length})</div>
            {arr(ifQ.data?.interfaces).slice(0, 8).map((i) => {
              const name = str(i.name ?? i.device);
              return (
                <div key={name} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-1.5">
                  <span className="font-mono text-ink">{name} <StatusPill tone={i.up ? "good" : "neutral"}>{i.up ? "UP" : "DOWN"}</StatusPill></span>
                  <button type="button" disabled={busy != null} onClick={() => void act(`if-${name}`, () => runNetInterfaceAction({ interface: name, action: "restart" }), `Restarted ${name}`, [["net-if"]])} className="og-btn og-btn-sm">Restart</button>
                </div>
              );
            })}
          </div>

          <div className="grid grid-cols-3 gap-2">
            <div className="rounded-xl border border-rule bg-fill/40 p-2.5">
              <div className="text-muted">Kernel Routes</div>
              <div className="tabular font-mono text-base font-semibold text-ink">{arr(rtQ.data?.routes).length}</div>
            </div>
            <div className="rounded-xl border border-rule bg-fill/40 p-2.5">
              <div className="text-muted">ARP / NDP</div>
              <div className="tabular font-mono text-base font-semibold text-ink">{arr(nbQ.data?.neighbours).length}</div>
            </div>
            <div className="rounded-xl border border-rule bg-fill/40 p-2.5">
              <div className="text-muted">Conntrack</div>
              <div className="tabular font-mono text-base font-semibold text-ink">{arr(cnQ.data?.connections).length}</div>
            </div>
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
