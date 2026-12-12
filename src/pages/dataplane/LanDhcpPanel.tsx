import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Pin, Plus, RotateCcw, Search, Trash2 } from "lucide-react";
import {
  deleteLanReservation,
  getDataplaneLan,
  promoteLanLease,
  resetIpptLearnedMac,
  saveDataplaneLan,
  upsertLanReservation,
  type LanNetworkConfig,
} from "@/lib/api";
import { QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export function LanDhcpPanel() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [cfg, setCfg] = useState<LanNetworkConfig | null>(null);
  const [dnsText, setDnsText] = useState("");

  const [resMac, setResMac] = useState("");
  const [resIp, setResIp] = useState("");
  const [resHost, setResHost] = useState("");

  const lanQ = useQuery({ queryKey: ["dataplane-lan"], queryFn: getDataplaneLan });

  useEffect(() => {
    if (lanQ.data?.config) {
      setCfg(lanQ.data.config);
      setDnsText(lanQ.data.config.dhcp.dnsServers.join(", "));
    }
  }, [lanQ.data]);

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      void qc.invalidateQueries({ queryKey: ["dataplane-lan"] });
      void qc.invalidateQueries({ queryKey: ["network-lan"] });
    } catch (e) {
      push("LAN / DHCP action failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const q = filter.trim().toLowerCase();
  const leases = (lanQ.data?.leases ?? []).filter(
    (l) => !q || `${l.mac} ${l.ip} ${l.hostname}`.toLowerCase().includes(q)
  );
  const reservations = (cfg?.dhcp.reservations ?? []).filter(
    (r) => !q || `${r.mac} ${r.ip} ${r.hostname}`.toLowerCase().includes(q)
  );
  const ipptSt = lanQ.data?.ipptStatus;

  return (
    <div className="space-y-4 text-xs">
      <QueryErrorBanner title="LAN / DHCP config unavailable" error={lanQ.error} onRetry={() => void lanQ.refetch()} />

      {cfg && (
        <>
          <div className="space-y-2.5 rounded-xl border border-rule bg-fill/40 p-3">
            <div className="font-semibold text-ink">LAN Interface &amp; Embedded RFC 2131 DHCPv4</div>
            <div className="grid grid-cols-3 gap-2">
              <label className="space-y-1">
                <span className="text-muted">Interface</span>
                <input value={cfg.lanIface} onChange={(e) => setCfg({ ...cfg, lanIface: e.target.value })} className="og-input font-mono" />
              </label>
              <label className="space-y-1">
                <span className="text-muted">LAN IPv4</span>
                <input value={cfg.lanIp} onChange={(e) => setCfg({ ...cfg, lanIp: e.target.value })} className="og-input font-mono" />
              </label>
              <label className="space-y-1">
                <span className="text-muted">Prefix</span>
                <input value={String(cfg.lanPrefix)} onChange={(e) => setCfg({ ...cfg, lanPrefix: Number(e.target.value) || 24 })} className="og-input font-mono tabular" />
              </label>
            </div>
            <label className="flex items-center gap-2 text-ink">
              <input type="checkbox" checked={cfg.dhcp.enabled} onChange={(e) => setCfg({ ...cfg, dhcp: { ...cfg.dhcp, enabled: e.target.checked } })} />
              Enable Embedded DHCPv4 Server
            </label>
            <div className="grid grid-cols-3 gap-2">
              <label className="space-y-1">
                <span className="text-muted">Pool Start</span>
                <input value={cfg.dhcp.startIp} onChange={(e) => setCfg({ ...cfg, dhcp: { ...cfg.dhcp, startIp: e.target.value } })} className="og-input font-mono" />
              </label>
              <label className="space-y-1">
                <span className="text-muted">Pool End</span>
                <input value={cfg.dhcp.endIp} onChange={(e) => setCfg({ ...cfg, dhcp: { ...cfg.dhcp, endIp: e.target.value } })} className="og-input font-mono" />
              </label>
              <label className="space-y-1">
                <span className="text-muted">Lease (s)</span>
                <input value={String(cfg.dhcp.leaseSecs)} onChange={(e) => setCfg({ ...cfg, dhcp: { ...cfg.dhcp, leaseSecs: Number(e.target.value) || 43200 } })} className="og-input font-mono tabular" />
              </label>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <label className="space-y-1">
                <span className="text-muted">DNS Servers (comma-separated)</span>
                <input value={dnsText} onChange={(e) => setDnsText(e.target.value)} placeholder="1.1.1.1, 9.9.9.9" className="og-input font-mono" />
              </label>
              <label className="space-y-1">
                <span className="text-muted">Domain</span>
                <input value={cfg.dhcp.domain} onChange={(e) => setCfg({ ...cfg, dhcp: { ...cfg.dhcp, domain: e.target.value } })} className="og-input font-mono" />
              </label>
            </div>
          </div>

          <div className="space-y-2.5 rounded-xl border border-rule bg-fill/40 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">Dynamic-MAC /32 IP Passthrough (IPPT)</span>
              <StatusPill tone={ipptSt?.enabled ? "accent" : "neutral"} mono>
                {ipptSt?.learnedMac ? `Learned: ${ipptSt.learnedMac}` : ipptSt?.configuredMac || "auto"}
              </StatusPill>
            </div>
            <label className="flex items-center gap-2 text-ink">
              <input type="checkbox" checked={cfg.ippt.enabled} onChange={(e) => setCfg({ ...cfg, ippt: { ...cfg.ippt, enabled: e.target.checked } })} />
              Enable IPPT /32 WAN Passthrough
            </label>
            <div className="grid grid-cols-3 gap-2">
              <label className="col-span-2 space-y-1">
                <span className="text-muted">Target MAC (&quot;auto&quot; learns first downstream router)</span>
                <input value={cfg.ippt.mac} onChange={(e) => setCfg({ ...cfg, ippt: { ...cfg.ippt, mac: e.target.value } })} placeholder="auto or aa:bb:cc:dd:ee:ff" className="og-input font-mono" />
              </label>
              <label className="space-y-1">
                <span className="text-muted">Lease (60–120s)</span>
                <input value={String(cfg.ippt.leaseSecs)} onChange={(e) => setCfg({ ...cfg, ippt: { ...cfg.ippt, leaseSecs: Number(e.target.value) || 90 } })} className="og-input font-mono tabular" />
              </label>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <button
                type="button"
                disabled={busy != null}
                onClick={() => void act("reset-mac", resetIpptLearnedMac, "Learned IPPT MAC cleared")}
                className="og-btn og-btn-sm"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden /> Reset Learned MAC
              </button>
              <button
                type="button"
                disabled={busy != null}
                onClick={() =>
                  void act(
                    "save-lan",
                    () =>
                      saveDataplaneLan({
                        ...cfg,
                        dhcp: {
                          ...cfg.dhcp,
                          dnsServers: dnsText.split(",").map((x) => x.trim()).filter(Boolean),
                        },
                      }),
                    "LAN, DHCP & IPPT configuration saved"
                  )
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                Save LAN / DHCP / IPPT
              </button>
            </div>
          </div>
        </>
      )}

      <div className="relative">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" aria-hidden />
        <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter live leases & reservations…" className="og-input pl-8" />
      </div>

      <div className="space-y-2 rounded-xl border border-rule p-3">
        <div className="font-semibold text-ink">Active DHCPv4 Leases ({leases.length})</div>
        {leases.length === 0 ? (
          <div className="text-muted">No active DHCPv4 leases.</div>
        ) : (
          leases.map((l) => (
            <div key={l.mac} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5">
              <div className="min-w-0 font-mono">
                <div className="truncate text-ink">{l.ip} · {l.hostname || "(unnamed)"}</div>
                <div className="text-[11px] text-muted">{l.mac}</div>
              </div>
              <button
                type="button"
                disabled={busy != null}
                onClick={() => void act(`pin-${l.mac}`, () => promoteLanLease({ mac: l.mac, hostname: l.hostname || undefined }), `Pinned ${l.ip} as static reservation`)}
                className="og-btn og-btn-sm shrink-0"
              >
                <Pin className="h-3 w-3" aria-hidden /> Pin Static
              </button>
            </div>
          ))
        )}
      </div>

      <div className="space-y-2 rounded-xl border border-rule p-3">
        <div className="font-semibold text-ink">Static Reservations ({reservations.length})</div>
        <div className="grid grid-cols-4 gap-1.5">
          <input value={resMac} onChange={(e) => setResMac(e.target.value)} placeholder="aa:bb:cc:dd:ee:ff" className="og-input font-mono" />
          <input value={resIp} onChange={(e) => setResIp(e.target.value)} placeholder="192.168.1.50" className="og-input font-mono" />
          <input value={resHost} onChange={(e) => setResHost(e.target.value)} placeholder="hostname" className="og-input font-mono" />
          <button
            type="button"
            disabled={busy != null || !resMac.trim() || !resIp.trim()}
            onClick={() =>
              void act(
                "add-res",
                () =>
                  upsertLanReservation({
                    id: `res-${resMac.trim().replace(/:/g, "")}`,
                    mac: resMac.trim(),
                    ip: resIp.trim(),
                    hostname: resHost.trim(),
                  }),
                "Static reservation saved"
              ).then(() => { setResMac(""); setResIp(""); setResHost(""); })
            }
            className="og-btn og-btn-sm"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden /> Add
          </button>
        </div>
        {reservations.map((r) => (
          <div key={r.id} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5">
            <span className="truncate font-mono text-ink">{r.hostname || r.id} · {r.ip} ({r.mac})</span>
            <button type="button" disabled={busy != null} onClick={() => void act(`del-res-${r.id}`, () => deleteLanReservation(r.id), "Reservation removed")} className="og-btn og-btn-ghost og-btn-sm text-bad-ink" aria-label={`Delete ${r.mac}`}>
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
