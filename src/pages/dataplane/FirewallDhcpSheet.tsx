import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import {
  deleteDhcpDomain, deleteDhcpHost, deleteFirewallForwarding, deleteFirewallRedirect, deleteFirewallRule, deleteNetStaticRoute,
  getDhcp, getFirewall, getMwan3, getNetConnections, getNetInterfaces, getNetNeighbours, getNetRoutes, getNetStaticRoutes,
  runNetInterfaceAction, saveDhcpDnsmasq, saveDhcpDomain, saveDhcpHost, saveFirewallForwarding, saveFirewallRedirect,
  saveFirewallRule, saveFirewallZone, saveNetStaticRoute,
} from "@/lib/api";
import { formatBytes, NO_DATA } from "@/lib/format";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { ScrollTableWrap, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export type FirewallDhcpTab = "firewall" | "dhcp" | "net";
type Rec = Record<string, unknown>;
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = NO_DATA): string => (typeof v === "string" && v ? v : v != null ? String(v) : fb);

function RowItem({ label, onDelete, busy }: { label: React.ReactNode; onDelete: () => void; busy: boolean }) {
  return (
    <div className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-1.5 text-xs">
      <span className="truncate font-mono text-ink">{label}</span>
      <button type="button" disabled={busy} onClick={onDelete} className="og-btn og-btn-ghost og-btn-sm text-bad-ink" aria-label="Delete item">
        <Trash2 className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}

export function FirewallDhcpSheet({ open, initialTab, onClose }: { open: boolean; initialTab: FirewallDhcpTab; onClose: () => void }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [tab, setTab] = useState<FirewallDhcpTab>(initialTab);
  const [busy, setBusy] = useState(false);

  const [fwdSrc, setFwdSrc] = useState("lan");
  const [fwdDest, setFwdDest] = useState("wan");
  const [redName, setRedName] = useState("");
  const [redDport, setRedDport] = useState("");
  const [redDestIp, setRedDestIp] = useState("");
  const [ruleName, setRuleName] = useState("");
  const [rulePort, setRulePort] = useState("");
  const [hostName, setHostName] = useState("");
  const [hostMac, setHostMac] = useState("");
  const [hostIp, setHostIp] = useState("");
  const [domName, setDomName] = useState("");
  const [domIp, setDomIp] = useState("");
  const [dnsDomain, setDnsDomain] = useState("lan");
  const [dnsLocal, setDnsLocal] = useState("/lan/");
  const [routeTarget, setRouteTarget] = useState("");
  const [routeGw, setRouteGw] = useState("");
  const [routeIface, setRouteIface] = useState("lan");

  useEffect(() => {
    if (open) setTab(initialTab);
  }, [open, initialTab]);

  const fwQ = useQuery({ queryKey: ["admin-fw"], queryFn: () => getFirewall<Rec>(), enabled: open && tab === "firewall" });
  const dhcpQ = useQuery({ queryKey: ["admin-dhcp"], queryFn: () => getDhcp<Rec>(), enabled: open && tab === "dhcp" });

  useEffect(() => {
    const dm = arr(dhcpQ.data?.dnsmasq)[0];
    if (dm) {
      setDnsDomain(s(dm.domain, "lan"));
      setDnsLocal(s(dm.local, "/lan/"));
    }
  }, [dhcpQ.data]);
  const ifQ = useQuery({ queryKey: ["admin-ifaces"], queryFn: () => getNetInterfaces<Rec>(), enabled: open && tab === "net" });
  const rtQ = useQuery({ queryKey: ["admin-routes"], queryFn: () => getNetRoutes<Rec>(), enabled: open && tab === "net" });
  const srQ = useQuery({ queryKey: ["admin-sroutes"], queryFn: () => getNetStaticRoutes<Rec>(), enabled: open && tab === "net" });
  const nbQ = useQuery({ queryKey: ["admin-neigh"], queryFn: () => getNetNeighbours<Rec>(), enabled: open && tab === "net" });
  const ctQ = useQuery({ queryKey: ["admin-conntrack"], queryFn: () => getNetConnections<Rec>(), enabled: open && tab === "net" });
  const mwQ = useQuery({ queryKey: ["admin-mwan3"], queryFn: () => getMwan3<Rec>(), enabled: open && tab === "net" });

  const act = async (fn: () => Promise<unknown>, okMsg: string, key: string[]) => {
    setBusy(true);
    try {
      await fn();
      push(okMsg, "success");
      void qc.invalidateQueries({ queryKey: key });
    } catch (e) {
      push("Operation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <InspectorSheet open={open} onClose={onClose} title="Edge Firewall, DHCP & Routing" subtitle="OpenWrt UCI firewall, dnsmasq, netifd, routes & MWAN3" widthClass="md:w-[560px] lg:w-[640px]">
      <div className="mb-4 flex gap-1.5 rounded-xl border border-rule bg-fill/60 p-1">
        {([["firewall", "Firewall"], ["dhcp", "DHCP / DNS"], ["net", "Interfaces / Routes"]] as const).map(([k, lbl]) => (
          <button key={k} type="button" onClick={() => setTab(k)} className={`og-btn og-btn-sm flex-1 ${tab === k ? "og-btn-primary" : "og-btn-ghost"}`}>{lbl}</button>
        ))}
      </div>

      {tab === "firewall" && (
        <div className="space-y-4">
          <QueryErrorBanner title="Firewall config unavailable" error={fwQ.error} onRetry={() => void fwQ.refetch()} />
          <div className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-[0.04em] text-muted">Zones</h3>
            <ScrollTableWrap label="Firewall zones">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-rule bg-fill/60 text-[11px] text-muted">
                  <tr><th className="px-2.5 py-1.5">Zone</th><th className="px-2.5 py-1.5">In / Out / Fwd</th><th className="px-2.5 py-1.5 text-right">Masq</th></tr>
                </thead>
                <tbody className="divide-y divide-rule">
                  {arr(fwQ.data?.zones).map((z) => (
                    <tr key={s(z.id)}>
                      <td className="font-mono px-2.5 py-1.5 text-ink">{s(z.name)}</td>
                      <td className="font-mono px-2.5 py-1.5 text-ink-2">{s(z.input)} / {s(z.output)} / {s(z.forward)}</td>
                      <td className="px-2.5 py-1.5 text-right">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            void act(
                              () =>
                                saveFirewallZone({
                                  id: s(z.id, ""),
                                  input: s(z.input, "ACCEPT"),
                                  output: s(z.output, "ACCEPT"),
                                  forward: s(z.forward, "REJECT"),
                                  masq: !Boolean(z.masq),
                                  mtuFix: Boolean(z.mtuFix ?? z.mtu_fix),
                                }),
                              `Zone ${s(z.name)} updated`,
                              ["admin-fw", "banner-firewall"]
                            )
                          }
                          className="og-btn og-btn-sm"
                        >
                          {z.masq ? "On" : "Off"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollTableWrap>
          </div>

          <div className="space-y-1.5">
            <h3 className="text-xs font-semibold uppercase tracking-[0.04em] text-muted">Forwardings</h3>
            <div className="flex gap-1.5">
              <input value={fwdSrc} onChange={(e) => setFwdSrc(e.target.value)} placeholder="src" className="og-input font-mono" />
              <input value={fwdDest} onChange={(e) => setFwdDest(e.target.value)} placeholder="dest" className="og-input font-mono" />
              <button type="button" disabled={busy} onClick={() => void act(() => saveFirewallForwarding({ src: fwdSrc.trim(), dest: fwdDest.trim(), enabled: true }), "Forwarding added", ["admin-fw"])} className="og-btn og-btn-primary og-btn-sm shrink-0">Add</button>
            </div>
            {arr(fwQ.data?.forwardings).map((f) => (
              <RowItem key={s(f.id)} busy={busy} label={`${s(f.src)} -> ${s(f.dest)}`} onDelete={() => void act(() => deleteFirewallForwarding({ id: f.id }), "Forwarding removed", ["admin-fw"])} />
            ))}
          </div>

          <div className="space-y-1.5">
            <h3 className="text-xs font-semibold uppercase tracking-[0.04em] text-muted">Port Forwards (Redirects)</h3>
            <div className="grid grid-cols-4 gap-1.5">
              <input value={redName} onChange={(e) => setRedName(e.target.value)} placeholder="Name" className="og-input" />
              <input value={redDport} onChange={(e) => setRedDport(e.target.value)} placeholder="WAN Port" className="og-input font-mono" />
              <input value={redDestIp} onChange={(e) => setRedDestIp(e.target.value)} placeholder="LAN IP" className="og-input font-mono" />
              <button
                type="button"
                disabled={busy || !redDport.trim() || !redDestIp.trim()}
                onClick={() =>
                  void act(
                    () =>
                      saveFirewallRedirect({
                        name: redName.trim() || `fwd-${redDport.trim()}`,
                        src: "wan",
                        dest: "lan",
                        proto: "tcp udp",
                        srcDport: redDport.trim(),
                        destIp: redDestIp.trim(),
                        destPort: redDport.trim(),
                        enabled: true,
                      }),
                    "Port forward added",
                    ["admin-fw"]
                  )
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                Add
              </button>
            </div>
            {arr(fwQ.data?.redirects).map((r) => (
              <RowItem
                key={s(r.id)}
                busy={busy}
                label={`${s(r.name)} :${s(r.srcDport ?? r.src_dport)} -> ${s(r.destIp ?? r.dest_ip)}:${s(r.destPort ?? r.dest_port)}`}
                onDelete={() => void act(() => deleteFirewallRedirect({ id: r.id }), "Port forward removed", ["admin-fw"])}
              />
            ))}
          </div>

          <div className="space-y-1.5">
            <h3 className="text-xs font-semibold uppercase tracking-[0.04em] text-muted">Traffic Rules</h3>
            <div className="grid grid-cols-3 gap-1.5">
              <input value={ruleName} onChange={(e) => setRuleName(e.target.value)} placeholder="Rule name" className="og-input" />
              <input value={rulePort} onChange={(e) => setRulePort(e.target.value)} placeholder="Dest port" className="og-input font-mono" />
              <button
                type="button"
                disabled={busy || !ruleName.trim()}
                onClick={() =>
                  void act(
                    () =>
                      saveFirewallRule({
                        name: ruleName.trim(),
                        src: "wan",
                        proto: "tcp",
                        destPort: rulePort.trim() || "",
                        target: "ACCEPT",
                        enabled: true,
                      }),
                    "Traffic rule added",
                    ["admin-fw"]
                  )
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                Add Rule
              </button>
            </div>
            {arr(fwQ.data?.rules).slice(0, 12).map((r) => (
              <RowItem key={s(r.id)} busy={busy} label={`${s(r.name)} (${s(r.target)})`} onDelete={() => void act(() => deleteFirewallRule({ id: r.id }), "Traffic rule removed", ["admin-fw"])} />
            ))}
          </div>
        </div>
      )}

      {tab === "dhcp" && (
        <div className="space-y-4">
          <QueryErrorBanner title="DHCP config unavailable" error={dhcpQ.error} onRetry={() => void dhcpQ.refetch()} />
          <div className="space-y-1.5">
            <h3 className="text-xs font-semibold uppercase tracking-[0.04em] text-muted">Static DHCP Leases</h3>
            <div className="grid grid-cols-4 gap-1.5">
              <input value={hostName} onChange={(e) => setHostName(e.target.value)} placeholder="Host" className="og-input" />
              <input value={hostMac} onChange={(e) => setHostMac(e.target.value)} placeholder="MAC" className="og-input font-mono" />
              <input value={hostIp} onChange={(e) => setHostIp(e.target.value)} placeholder="IP" className="og-input font-mono" />
              <button
                type="button"
                disabled={busy || !hostMac.trim() || !hostIp.trim()}
                onClick={() =>
                  void act(
                    () =>
                      saveDhcpHost({
                        name: hostName.trim(),
                        mac: hostMac.trim(),
                        ip: hostIp.trim(),
                        leasetime: "12h",
                        dns: true,
                      }),
                    "Static lease saved",
                    ["admin-dhcp"]
                  )
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                Add
              </button>
            </div>
            {arr(dhcpQ.data?.hosts).map((h) => (
              <RowItem key={s(h.id)} busy={busy} label={`${s(h.name)} · ${s(h.ip)}`} onDelete={() => void act(() => deleteDhcpHost({ id: h.id }), "Static lease removed", ["admin-dhcp"])} />
            ))}
          </div>

          <div className="space-y-1.5">
            <h3 className="text-xs font-semibold uppercase tracking-[0.04em] text-muted">Custom DNS Hostnames</h3>
            <div className="grid grid-cols-3 gap-1.5">
              <input value={domName} onChange={(e) => setDomName(e.target.value)} placeholder="gw.lan" className="og-input font-mono" />
              <input value={domIp} onChange={(e) => setDomIp(e.target.value)} placeholder="192.168.225.1" className="og-input font-mono" />
              <button
                type="button"
                disabled={busy || !domName.trim() || !domIp.trim()}
                onClick={() => void act(() => saveDhcpDomain({ name: domName.trim(), ip: domIp.trim() }), "DNS host saved", ["admin-dhcp"])}
                className="og-btn og-btn-primary og-btn-sm"
              >
                Add
              </button>
            </div>
            {arr(dhcpQ.data?.domains).map((d) => (
              <RowItem key={s(d.id)} busy={busy} label={`${s(d.name)} -> ${s(d.ip)}`} onDelete={() => void act(() => deleteDhcpDomain({ id: d.id }), "DNS host removed", ["admin-dhcp"])} />
            ))}
          </div>

          <div className="space-y-1.5 border-t border-rule pt-3">
            <h3 className="text-xs font-semibold uppercase tracking-[0.04em] text-muted">Dnsmasq Local Domain</h3>
            <div className="grid grid-cols-3 gap-1.5">
              <input value={dnsDomain} onChange={(e) => setDnsDomain(e.target.value)} placeholder="lan" className="og-input font-mono" />
              <input value={dnsLocal} onChange={(e) => setDnsLocal(e.target.value)} placeholder="/lan/" className="og-input font-mono" />
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  const dm = arr(dhcpQ.data?.dnsmasq)[0];
                  void act(
                    () =>
                      saveDhcpDnsmasq({
                        id: s(dm?.id, "cfg01411c"),
                        domain: dnsDomain.trim() || "lan",
                        local: dnsLocal.trim() || "/lan/",
                        flags: (dm?.flags as Record<string, boolean> | undefined) ?? {},
                      }),
                    "Dnsmasq updated",
                    ["admin-dhcp"]
                  );
                }}
                className="og-btn og-btn-primary og-btn-sm"
              >
                Save
              </button>
            </div>
          </div>
        </div>
      )}

      {tab === "net" && (
        <div className="space-y-4">
          <QueryErrorBanner title="Network interfaces unavailable" error={ifQ.error ?? rtQ.error} onRetry={() => void ifQ.refetch()} />
          <div className="space-y-1.5">
            <h3 className="text-xs font-semibold uppercase tracking-[0.04em] text-muted">
              Interfaces ({arr(ifQ.data?.interfaces).length}) · MWAN3 {mwQ.data?.running ? "Running" : "Stopped"}
            </h3>
            {arr(ifQ.data?.interfaces).map((ifc) => (
              <div key={s(ifc.name)} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-2 text-xs">
                <div>
                  <span className="font-mono font-semibold text-ink">{s(ifc.name)}</span>{" "}
                  <StatusPill tone={ifc.up ? "good" : "neutral"}>{ifc.up ? "UP" : "DOWN"}</StatusPill>
                  <div className="tabular font-mono text-[11px] text-muted">
                    {Array.isArray(ifc.ipv4) && ifc.ipv4.length > 0 ? String(ifc.ipv4[0]) : NO_DATA} · RX {formatBytes(typeof ifc.rxBytes === "number" ? ifc.rxBytes : null)}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void act(
                      () => runNetInterfaceAction({ name: s(ifc.name, ""), action: ifc.up ? "down" : "up" }),
                      `Interface ${s(ifc.name)} toggled`,
                      ["admin-ifaces"]
                    )
                  }
                  className="og-btn og-btn-sm"
                >
                  {ifc.up ? "Down" : "Up"}
                </button>
              </div>
            ))}
          </div>

          <div className="space-y-1.5">
            <h3 className="text-xs font-semibold uppercase tracking-[0.04em] text-muted">Static Routes</h3>
            <div className="grid grid-cols-4 gap-1.5">
              <input value={routeTarget} onChange={(e) => setRouteTarget(e.target.value)} placeholder="10.0.0.0/24" className="og-input font-mono" />
              <input value={routeGw} onChange={(e) => setRouteGw(e.target.value)} placeholder="Gateway" className="og-input font-mono" />
              <input value={routeIface} onChange={(e) => setRouteIface(e.target.value)} placeholder="lan" className="og-input font-mono" />
              <button
                type="button"
                disabled={busy || !routeTarget.trim()}
                onClick={() => void act(() => saveNetStaticRoute({ target: routeTarget.trim(), gateway: routeGw.trim(), interface: routeIface.trim() }), "Static route saved", ["admin-sroutes"])}
                className="og-btn og-btn-primary og-btn-sm"
              >
                Add
              </button>
            </div>
            {arr(srQ.data?.routes).map((r) => (
              <RowItem key={s(r.id)} busy={busy} label={`${s(r.target)} via ${s(r.gateway)} (${s(r.interface)})`} onDelete={() => void act(() => deleteNetStaticRoute({ id: r.id }), "Static route deleted", ["admin-sroutes"])} />
            ))}
          </div>

          <div className="grid grid-cols-3 gap-2 rounded-xl border border-rule bg-fill/60 p-2.5 text-xs">
            <div><div className="text-muted">Kernel Routes</div><div className="tabular font-mono font-semibold text-ink">{arr(rtQ.data?.routes).length}</div></div>
            <div><div className="text-muted">Neighbours</div><div className="tabular font-mono font-semibold text-ink">{arr(nbQ.data?.neighbours).length}</div></div>
            <div><div className="text-muted">Conntrack</div><div className="tabular font-mono font-semibold text-ink">{arr(ctQ.data?.connections).length}</div></div>
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
