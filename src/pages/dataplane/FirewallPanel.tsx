import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, RotateCcw } from "lucide-react";
import { confirmDataplaneFirewall, getDataplaneFirewall, revertDataplaneFirewall, saveDataplaneFirewall, type FirewallConfig } from "@/lib/api";
import { QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { FirewallRules, PortForwards } from "./FirewallEntries";
import { CheckField, Disclosure, Panel, SelectField, TextField } from "./form";
import { intIn, rangeError, useAction, useDraft } from "./use-form";

const REFRESH = ["dataplane-firewall", "banner-firewall"];
const SWITCHES = [
  ["enabled", "Firewall on", undefined],
  ["wanDefaultDrop", "Drop unasked traffic from the internet", undefined],
  ["natMasquerade", "Share one address (NAT)", undefined],
] as const;
const MORE_SWITCHES = [
  ["lanSafeGuard", "Accept all other LAN traffic to the gateway", "The console, DHCP, DNS and time are always open to the LAN"],
  ["sshAllowLan", "Allow SSH from the LAN", undefined],
  ["tcpMssClamp", "Fit TCP segments to the link (MSS clamp)", undefined],
  ["ipv6PrefixSharing", "Share the IPv6 prefix with the LAN", "Off blocks IPv6 from the LAN to the internet"],
] as const;

const OFFLOAD: [string, string][] = [["ipa", "Hardware only"], ["software", "Software when the hardware is idle"]];

function toView(c: FirewallConfig) {
  const { portForwards: _pf, rules: _r, ...policy } = c;
  return { ...policy, ipv6PrefixSharing: c.ipv6PrefixSharing !== false, dmzIp: c.dmzIp ?? "", sshPort: String(c.sshPort) };
}

export function FirewallPanel() {
  const qc = useQueryClient();
  const { busy, run } = useAction("Firewall change failed");
  const [filter, setFilter] = useState("");
  const [trial, setTrial] = useState(true);
  const [trialSecs, setTrialSecs] = useState("60");
  const [now, setNow] = useState(() => Date.now());

  const fwQ = useQuery({
    queryKey: ["dataplane-firewall"],
    queryFn: getDataplaneFirewall,
    refetchInterval: (q) => (q.state.data?.revert?.pending ? 5_000 : false),
  });
  const stored = fwQ.data?.config;
  const source = useMemo(() => (stored ? toView(stored) : null), [stored]);
  const { value: v, dirty, set, reset } = useDraft(source);

  const rev = fwQ.data?.revert;
  const pending = Boolean(rev?.pending);
  useEffect(() => {
    if (!pending) return;
    setNow(Date.now());
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [pending]);
  const left = rev?.pending
    ? Math.max(0, rev.expiresAt != null ? Math.ceil(rev.expiresAt - now / 1000) : Math.round(rev.remainingSecs - (now - fwQ.dataUpdatedAt) / 1000))
    : 0;
  useEffect(() => {
    if (pending && left === 0) for (const k of REFRESH) void qc.invalidateQueries({ queryKey: [k] });
  }, [pending, left, qc]);

  const rt = fwQ.data?.runtime;
  const portError = v ? rangeError(v.sshPort, 1, 65535) : undefined;
  const secsError = trial ? rangeError(trialSecs, 15, 300) : undefined;
  const query = filter.trim().toLowerCase();

  const apply = () => {
    if (!stored || !v) return;
    // Forwards and rules are the stored ones: they have their own forms and are saved one by one.
    const body = {
      ...stored,
      ...v,
      sshPort: intIn(v.sshPort, 1, 65535) ?? stored.sshPort,
      dmzIp: v.dmzIp.trim() || null,
      portForwards: stored.portForwards,
      rules: stored.rules,
      safeApply: trial,
      ...(trial ? { revertSecs: intIn(trialSecs, 15, 300) ?? 60 } : {}),
    };
    void run("save", () => saveDataplaneFirewall(body), () => ({ title: trial ? "Firewall change on trial" : "Firewall saved", detail: trial ? `Keep it within ${trialSecs} seconds, or it is reverted.` : undefined }), REFRESH, reset);
  };

  return (
    <div className="space-y-3 text-xs">
      <QueryErrorBanner title="Firewall settings unavailable" error={fwQ.error} onRetry={() => void fwQ.refetch()} />
      {!v && !fwQ.error && <p className="text-muted">Loading firewall settings…</p>}

      {pending && (
        <div role="status" className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-warn/50 bg-warn-soft p-2.5 text-warn-ink">
          <span className="tabular font-semibold">On trial, reverts in {left} s</span>
          <div className="flex gap-1.5">
            <button type="button" disabled={busy != null} onClick={() => void run("revert", revertDataplaneFirewall, "Firewall change reverted", REFRESH, reset)} className="og-btn og-btn-sm">
              <RotateCcw className="h-3.5 w-3.5" aria-hidden /> Revert
            </button>
            <button type="button" disabled={busy != null} onClick={() => void run("confirm", confirmDataplaneFirewall, "Firewall change kept", REFRESH)} className="og-btn og-btn-primary og-btn-sm">
              <Check className="h-3.5 w-3.5" aria-hidden /> Keep
            </button>
          </div>
        </div>
      )}

      {v && stored && (
        <>
          <Panel
            title="Policy"
            aside={
              <>
                {rt && <StatusPill tone={rt.ipaOffloadActive ? "good" : "neutral"}>{rt.ipaOffloadActive ? "Hardware offload" : rt.softwareFlowtableActive ? "Software offload" : "No offload"}</StatusPill>}
                {rt?.ipptActive && <StatusPill tone="accent">Passthrough</StatusPill>}
              </>
            }
          >
            {SWITCHES.map(([k, label]) => <CheckField key={k} label={label} checked={v[k]} onChange={(on) => set({ [k]: on })} />)}
            <TextField
              label="DMZ host IPv4"
              value={v.dmzIp}
              onChange={(dmzIp) => set({ dmzIp })}
              placeholder="192.168.1.2"
              hint={v.dmzIp.trim() ? "Gets everything from the internet that no port forward takes, SSH included" : "Off. A host entered here gets everything from the internet that no port forward takes"}
              className="sm:max-w-md"
            />
            {rt?.wanIpv4Public === false && (v.dmzIp.trim() || stored.portForwards.some((p) => p.enabled)) && (
              <p className="rounded-xl border border-warn/40 bg-warn-soft p-2.5 text-warn-ink">
                The carrier gave this gateway the private address {rt.wanIpv4}. Nothing on the internet can reach a DMZ host or a port forward over IPv4 through it. For IPv6, add a firewall rule for the device instead.
              </p>
            )}
            <Disclosure title="More firewall settings">
              {MORE_SWITCHES.map(([k, label, hint]) => <CheckField key={k} label={label} hint={hint} checked={v[k]} onChange={(on) => set({ [k]: on })} />)}
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <TextField label="SSH port" value={v.sshPort} onChange={(sshPort) => set({ sshPort })} error={portError} numeric />
                <SelectField label="Offload" value={v.hwOffloadMode} onChange={(hwOffloadMode) => set({ hwOffloadMode })} options={v.hwOffloadMode === "none" ? [...OFFLOAD, ["none", "Hardware only (none)"]] : OFFLOAD} hint="The modem runs its hardware offload by itself" />
              </div>
            </Disclosure>
            <div className="flex flex-wrap items-end justify-between gap-2 border-t border-rule pt-2.5">
              <div className="flex flex-wrap items-end gap-3">
                <CheckField label="Revert unless I keep it" checked={trial} onChange={setTrial} />
                {trial && <TextField className="w-36" label="Seconds to keep (15 to 300)" value={trialSecs} onChange={setTrialSecs} error={secsError} numeric />}
              </div>
              <div className="ml-auto flex gap-1.5">
                {dirty && <button type="button" disabled={busy != null} onClick={reset} className="og-btn og-btn-ghost og-btn-sm">Discard</button>}
                <button type="button" disabled={busy != null || !dirty || Boolean(portError ?? secsError)} onClick={apply} className="og-btn og-btn-primary og-btn-sm">
                  {busy === "save" ? "Applying…" : "Apply policy"}
                </button>
              </div>
            </div>
          </Panel>

          {stored.portForwards.length + stored.rules.length > 5 && <TextField label="Find a forward or rule" value={filter} onChange={setFilter} placeholder="Name, port or address" mono={false} />}
          <PortForwards items={stored.portForwards} query={query} />
          <FirewallRules sshPort={Number(v.sshPort) || 22} items={stored.rules} query={query} />
        </>
      )}
    </div>
  );
}
