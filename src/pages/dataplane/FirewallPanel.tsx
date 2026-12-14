import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Plus, RotateCcw, Search, Trash2 } from "lucide-react";
import {
  confirmDataplaneFirewall,
  deleteFirewallRule,
  deletePortForward,
  getDataplaneFirewall,
  revertDataplaneFirewall,
  saveDataplaneFirewall,
  upsertFirewallRule,
  upsertPortForward,
  type FirewallConfig,
} from "@/lib/api";
import { QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export function FirewallPanel() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [safeApply, setSafeApply] = useState(true);

  const [cfg, setCfg] = useState<FirewallConfig | null>(null);
  const [pfName, setPfName] = useState("");
  const [pfProto, setPfProto] = useState<"tcp" | "udp" | "both">("tcp");
  const [pfExt, setPfExt] = useState("443");
  const [pfIp, setPfIp] = useState("");
  const [pfInt, setPfInt] = useState("");

  const [rName, setRName] = useState("");
  const [rDir, setRDir] = useState<"wan_in" | "lan_forward" | "wan_out">("wan_in");
  const [rProto, setRProto] = useState("tcp");
  const [rPort, setRPort] = useState("");
  const [rAction, setRAction] = useState<"accept" | "drop" | "reject">("accept");

  const [now, setNow] = useState(() => Date.now());
  const fwQ = useQuery({
    queryKey: ["dataplane-firewall"],
    queryFn: getDataplaneFirewall,
    refetchInterval: (q) => (q.state.data?.revert?.pending ? 5_000 : false),
  });

  useEffect(() => {
    if (fwQ.data?.config) setCfg(fwQ.data.config);
  }, [fwQ.data]);

  const revPending = Boolean(fwQ.data?.revert?.pending);
  useEffect(() => {
    if (!revPending) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [revPending]);

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      void qc.invalidateQueries({ queryKey: ["dataplane-firewall"] });
      void qc.invalidateQueries({ queryKey: ["banner-firewall"] });
    } catch (e) {
      push("Firewall action failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const q = filter.trim().toLowerCase();
  const forwards = (cfg?.portForwards ?? []).filter(
    (p) => !q || `${p.name} ${p.externalPort} ${p.internalIp} ${p.internalPort ?? ""}`.toLowerCase().includes(q)
  );
  const rules = (cfg?.rules ?? []).filter(
    (r) => !q || `${r.name} ${r.direction} ${r.proto} ${r.dstPort ?? ""} ${r.action}`.toLowerCase().includes(q)
  );
  const rev = fwQ.data?.revert;
  const rt = fwQ.data?.runtime;
  const revRemSecs = rev?.pending
    ? rev.expiresAt != null
      ? Math.max(0, Math.ceil(rev.expiresAt - now / 1000))
      : Math.max(0, Math.round(rev.remainingSecs - (now - fwQ.dataUpdatedAt) / 1000))
    : 0;

  useEffect(() => {
    if (rev?.pending && revRemSecs === 0) {
      void qc.invalidateQueries({ queryKey: ["dataplane-firewall"] });
      void qc.invalidateQueries({ queryKey: ["banner-firewall"] });
    }
  }, [rev?.pending, revRemSecs, qc]);

  return (
    <div className="space-y-4 text-xs">
      <QueryErrorBanner title="Firewall config unavailable" error={fwQ.error} onRetry={() => void fwQ.refetch()} />

      {rev?.pending && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-warn/50 bg-warn-soft p-2.5 text-warn-ink">
          <span className="font-semibold tabular">Trial active ({revRemSecs}s auto-revert)</span>
          <div className="flex gap-1.5">
            <button type="button" disabled={busy != null} onClick={() => void act("confirm", confirmDataplaneFirewall, "Firewall trial committed")} className="og-btn og-btn-primary og-btn-sm">
              <Check className="h-3.5 w-3.5" aria-hidden /> Confirm
            </button>
            <button type="button" disabled={busy != null} onClick={() => void act("revert", revertDataplaneFirewall, "Firewall trial reverted")} className="og-btn og-btn-danger og-btn-sm">
              <RotateCcw className="h-3.5 w-3.5" aria-hidden /> Revert
            </button>
          </div>
        </div>
      )}

      {cfg && (
        <div className="space-y-2.5 rounded-xl border border-rule bg-fill/40 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-ink">Atomic nftables Policy</span>
            <div className="flex flex-wrap gap-1">
              <StatusPill tone={rt?.ipaOffloadActive ? "good" : "neutral"} mono>
                {rt?.ipaOffloadActive ? "IPA HW NAT" : rt?.softwareFlowtableActive ? "SW Flowtable" : "Standard"}
              </StatusPill>
              {rt?.ipptActive && <StatusPill tone="accent" mono>IPPT</StatusPill>}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2">
            {(
              [
                ["enabled", "Firewall Enabled"],
                ["wanDefaultDrop", "WAN Default Drop"],
                ["lanSafeGuard", "LAN Management Guard"],
                ["sshAllowLan", "Allow LAN SSH"],
                ["tcpMssClamp", "TCP MSS Clamp"],
                ["natMasquerade", "NAT Masquerade"],
              ] as const
            ).map(([k, lbl]) => (
              <label key={k} className="flex items-center gap-2 text-ink-2">
                <input type="checkbox" checked={cfg[k]} onChange={(e) => setCfg({ ...cfg, [k]: e.target.checked })} />
                {lbl}
              </label>
            ))}
          </div>

          <div className="grid grid-cols-3 gap-2">
            <label className="space-y-1">
              <span className="text-muted">DMZ IPv4</span>
              <input value={cfg.dmzIp ?? ""} onChange={(e) => setCfg({ ...cfg, dmzIp: e.target.value.trim() || null })} placeholder="192.168.1.2" className="og-input font-mono" />
            </label>
            <label className="space-y-1">
              <span className="text-muted">SSH Port</span>
              <input value={String(cfg.sshPort)} onChange={(e) => setCfg({ ...cfg, sshPort: Number(e.target.value) || 22 })} className="og-input font-mono tabular" />
            </label>
            <label className="space-y-1">
              <span className="text-muted">Offload Mode</span>
              <select value={cfg.hwOffloadMode} onChange={(e) => setCfg({ ...cfg, hwOffloadMode: e.target.value })} className="og-input font-mono">
                <option value="ipa">IPA Hardware</option>
                <option value="software">Software Flowtable</option>
                <option value="none">None</option>
              </select>
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <label className="flex items-center gap-2 text-ink-2">
              <input type="checkbox" checked={safeApply} onChange={(e) => setSafeApply(e.target.checked)} />
              Safe-apply with 60s auto-revert
            </label>
            <button
              type="button"
              disabled={busy != null}
              onClick={() => void act("save-fw", () => saveDataplaneFirewall({ ...cfg, safeApply, revertSecs: 60 }), "Firewall policy applied")}
              className="og-btn og-btn-primary og-btn-sm"
            >
              Apply nftables
            </button>
          </div>
        </div>
      )}

      <div className="relative">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" aria-hidden />
        <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Search port-forwards & rules…" className="og-input pl-8" />
      </div>

      <div className="space-y-2 rounded-xl border border-rule p-3">
        <div className="font-semibold text-ink">Port Forwards ({forwards.length})</div>
        <div className="grid grid-cols-5 gap-1.5">
          <input value={pfName} onChange={(e) => setPfName(e.target.value)} placeholder="Name" className="og-input" />
          <select aria-label="Port forward protocol" value={pfProto} onChange={(e) => setPfProto(e.target.value as "tcp" | "udp" | "both")} className="og-input font-mono">
            <option value="tcp">tcp</option><option value="udp">udp</option><option value="both">both</option>
          </select>
          <input value={pfExt} onChange={(e) => setPfExt(e.target.value)} placeholder="Ext port" className="og-input font-mono tabular" />
          <input value={pfIp} onChange={(e) => setPfIp(e.target.value)} placeholder="192.168.1.10" className="og-input font-mono" />
          <input value={pfInt} onChange={(e) => setPfInt(e.target.value)} placeholder="Int port (opt)" className="og-input font-mono tabular" />
        </div>
        <div className="flex justify-end">
          <button
            type="button"
            disabled={busy != null || !pfName.trim() || !pfExt.trim() || !pfIp.trim()}
            onClick={() =>
              void act(
                "add-pf",
                () =>
                  upsertPortForward({
                    id: `pf-${Date.now()}`,
                    name: pfName.trim(),
                    enabled: true,
                    proto: pfProto,
                    externalPort: pfExt.trim(),
                    internalIp: pfIp.trim(),
                    internalPort: pfInt.trim() || null,
                  }),
                "Port forward added"
              ).then(() => { setPfName(""); setPfInt(""); })
            }
            className="og-btn og-btn-sm"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden /> Add Forward
          </button>
        </div>
        {forwards.map((pf) => (
          <div key={pf.id} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5">
            <span className="truncate font-mono text-ink">
              {pf.name} · {pf.proto} :{pf.externalPort} → {pf.internalIp}:{pf.internalPort || pf.externalPort}
            </span>
            <button type="button" disabled={busy != null} onClick={() => void act(`del-pf-${pf.id}`, () => deletePortForward(pf.id), "Port forward deleted")} className="og-btn og-btn-ghost og-btn-sm text-bad-ink" aria-label={`Delete ${pf.name}`}>
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        ))}
      </div>

      <div className="space-y-2 rounded-xl border border-rule p-3">
        <div className="font-semibold text-ink">Custom Rules ({rules.length})</div>
        <div className="grid grid-cols-5 gap-1.5">
          <input value={rName} onChange={(e) => setRName(e.target.value)} placeholder="Rule name" className="og-input" />
          <select aria-label="Rule direction" value={rDir} onChange={(e) => setRDir(e.target.value as "wan_in" | "lan_forward" | "wan_out")} className="og-input font-mono">
            <option value="wan_in">wan_in</option><option value="lan_forward">lan_fwd</option><option value="wan_out">wan_out</option>
          </select>
          <select aria-label="Rule protocol" value={rProto} onChange={(e) => setRProto(e.target.value)} className="og-input font-mono">
            <option value="tcp">tcp</option><option value="udp">udp</option><option value="both">both</option><option value="icmp">icmp</option><option value="any">any</option>
          </select>
          <input value={rPort} onChange={(e) => setRPort(e.target.value)} placeholder="Dst port" className="og-input font-mono tabular" />
          <select aria-label="Rule action" value={rAction} onChange={(e) => setRAction(e.target.value as "accept" | "drop" | "reject")} className="og-input font-mono">
            <option value="accept">accept</option><option value="drop">drop</option><option value="reject">reject</option>
          </select>
        </div>
        <div className="flex justify-end">
          <button
            type="button"
            disabled={busy != null || !rName.trim()}
            onClick={() =>
              void act(
                "add-rule",
                () =>
                  upsertFirewallRule({
                    id: `rule-${Date.now()}`,
                    name: rName.trim(),
                    enabled: true,
                    direction: rDir,
                    proto: rProto,
                    dstPort: rPort.trim() || null,
                    action: rAction,
                  }),
                "Firewall rule added"
              ).then(() => { setRName(""); setRPort(""); })
            }
            className="og-btn og-btn-sm"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden /> Add Rule
          </button>
        </div>
        {rules.map((r) => (
          <div key={r.id} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5">
            <span className="truncate font-mono text-ink">
              {r.name} · {r.direction} {r.proto}{r.dstPort ? `:${r.dstPort}` : ""} → {r.action}
            </span>
            <button type="button" disabled={busy != null} onClick={() => void act(`del-r-${r.id}`, () => deleteFirewallRule(r.id), "Rule deleted")} className="og-btn og-btn-ghost og-btn-sm text-bad-ink" aria-label={`Delete ${r.name}`}>
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
