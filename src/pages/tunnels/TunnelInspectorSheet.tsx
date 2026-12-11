import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  getWarpAccount, installCloudflared, installWarp, loginTailscale, logoutTailscale, registerWarp, removeCloudflared,
  removeWarp, saveCloudflaredConfig, saveTailscaleSettings, saveWarpPolicy, setCloudflaredService, setTailscaleService,
  setWarpConnection, setWarpLicense, setWarpTeams,
} from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export type TunnelMode = "tailscale" | "cloudflared" | "warp";
type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

export function TunnelInspectorSheet({
  open, mode, tailscale, cloudflared, warp, onClose,
}: {
  open: boolean; mode: TunnelMode; tailscale: Rec; cloudflared: Rec; warp: Rec; onClose: () => void;
}) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);

  const [tsAuthKey, setTsAuthKey] = useState("");
  const [tsHostname, setTsHostname] = useState("");
  const [tsAcceptRoutes, setTsAcceptRoutes] = useState(false);
  const [tsAdvRoutes, setTsAdvRoutes] = useState("");
  const [tsAdvExit, setTsAdvExit] = useState(false);
  const [tsExitNode, setTsExitNode] = useState("");
  const [tsSsh, setTsSsh] = useState(false);
  const [tsShields, setTsShields] = useState(false);

  const [cfToken, setCfToken] = useState("");
  const [cfProtocol, setCfProtocol] = useState("auto");
  const [cfEdgeIp, setCfEdgeIp] = useState("auto");
  const [cfLoopback, setCfLoopback] = useState("");
  const [cfAutostart, setCfAutostart] = useState(true);

  const [warpMode, setWarpMode] = useState("off");
  const [warpMtu, setWarpMtu] = useState("1280");
  const [warpKeepalive, setWarpKeepalive] = useState("25");
  const [warpEndpoint, setWarpEndpoint] = useState("");
  const [warpLicense, setWarpLicenseKey] = useState("");
  const [warpTeam, setWarpTeam] = useState("");
  const [warpTeamToken, setWarpTeamToken] = useState("");

  const warpAccQ = useQuery({ queryKey: ["vpn-warp-account"], queryFn: () => getWarpAccount<Rec>(), enabled: open && mode === "warp" });

  useEffect(() => {
    if (!open) return;
    if (mode === "tailscale") {
      const cfg = rec(tailscale.settings);
      setTsHostname(s(cfg.hostname));
      setTsAcceptRoutes(Boolean(cfg.acceptRoutes));
      setTsAdvRoutes(Array.isArray(cfg.advertiseRoutes) ? cfg.advertiseRoutes.join(", ") : "");
      setTsAdvExit(Boolean(cfg.advertiseExitNode));
      setTsExitNode(s(cfg.exitNode));
      setTsSsh(Boolean(cfg.ssh));
      setTsShields(Boolean(cfg.shieldsUp));
      setTsAuthKey("");
    } else if (mode === "cloudflared") {
      const cfg = rec(cloudflared.config);
      setCfToken("");
      setCfProtocol(s(cfg.protocol, "auto"));
      setCfEdgeIp(s(cfg.edgeIpVersion, "auto"));
      setCfLoopback(s(cfg.loopbackIp));
      setCfAutostart(cfg.autostart !== false);
    } else if (mode === "warp") {
      const pol = rec(warp.policy);
      const ifc = rec(warp.interface);
      setWarpMode(s(pol.mode, "off"));
      setWarpMtu(s(ifc.mtu, "1280"));
      setWarpKeepalive(s(ifc.keepalive, "25"));
      setWarpEndpoint(s(ifc.endpoint ?? ifc.endpointOverride));
      setWarpLicenseKey("");
      setWarpTeam("");
      setWarpTeamToken("");
    }
  }, [open, mode, tailscale, cloudflared, warp]);

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string, invalidate: string[][]) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      for (const k of invalidate) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      push("Tunnel update failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const title = mode === "tailscale" ? "Tailscale Mesh Inspector" : mode === "cloudflared" ? "Cloudflare Tunnel Inspector" : "Cloudflare WARP Inspector";
  const tsSt = rec(tailscale.status);
  const tsSvc = rec(tailscale.service);
  const cfSvc = rec(cloudflared.service);
  const warpIf = rec(warp.interface);

  return (
    <InspectorSheet open={open} onClose={onClose} title={title} widthClass="md:w-[500px] lg:w-[540px]">
      {mode === "tailscale" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" disabled={busy === "ts-svc"} onClick={() => void act("ts-svc", () => setTailscaleService({ action: tsSvc.running ? "restart" : "start" }), "Tailscale service updated", [["vpn-tailscale"]])} className="og-btn og-btn-sm">
              {tsSvc.running ? "Restart Daemon" : "Start Daemon"}
            </button>
            <button type="button" disabled={busy === "ts-logout"} onClick={() => void act("ts-logout", () => logoutTailscale({}), "Tailscale logged out", [["vpn-tailscale"]])} className="og-btn og-btn-danger og-btn-sm">
              Logout
            </button>
          </div>

          <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
            <div className="text-xs font-semibold text-ink">Authenticate / Re-key</div>
            <div className="flex gap-1.5">
              <input type="password" value={tsAuthKey} onChange={(e) => setTsAuthKey(e.target.value)} placeholder="tskey-auth-... (optional)" className="og-input font-mono" />
              <button type="button" disabled={busy === "ts-login"} onClick={() => void act("ts-login", () => loginTailscale(tsAuthKey.trim() ? { authKey: tsAuthKey.trim() } : {}), "Tailscale login initiated", [["vpn-tailscale"]])} className="og-btn og-btn-primary og-btn-sm shrink-0">
                Login
              </button>
            </div>
            {typeof tsSt.authUrl === "string" && tsSt.authUrl && (
              <a href={tsSt.authUrl} target="_blank" rel="noreferrer" className="block truncate font-mono text-xs text-accent underline">{tsSt.authUrl}</a>
            )}
          </div>

          <div className="space-y-2.5">
            <label className="block space-y-1 text-xs"><span className="text-muted">Node Hostname</span><input value={tsHostname} onChange={(e) => setTsHostname(e.target.value)} className="og-input font-mono" /></label>
            <label className="block space-y-1 text-xs"><span className="text-muted">Advertise Subnet Routes (comma-separated CIDRs)</span><input value={tsAdvRoutes} onChange={(e) => setTsAdvRoutes(e.target.value)} placeholder="192.168.225.0/24" className="og-input font-mono" /></label>
            <label className="block space-y-1 text-xs"><span className="text-muted">Use Exit Node (empty to disable)</span><input value={tsExitNode} onChange={(e) => setTsExitNode(e.target.value)} className="og-input font-mono" /></label>
            <div className="grid grid-cols-2 gap-2 text-xs text-ink">
              <label className="flex items-center gap-2"><input type="checkbox" checked={tsAcceptRoutes} onChange={(e) => setTsAcceptRoutes(e.target.checked)} />Accept Routes</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={tsAdvExit} onChange={(e) => setTsAdvExit(e.target.checked)} />Advertise Exit Node</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={tsSsh} onChange={(e) => setTsSsh(e.target.checked)} />Tailscale SSH</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={tsShields} onChange={(e) => setTsShields(e.target.checked)} />Shields Up</label>
            </div>
            <div className="flex justify-end pt-1">
              <button
                type="button"
                disabled={busy === "ts-save"}
                onClick={() => void act("ts-save", () => saveTailscaleSettings({ hostname: tsHostname.trim(), acceptRoutes: tsAcceptRoutes, advertiseRoutes: tsAdvRoutes.split(",").map((x) => x.trim()).filter(Boolean), advertiseExitNode: tsAdvExit, exitNode: tsExitNode.trim(), ssh: tsSsh, shieldsUp: tsShields }), "Tailscale settings applied", [["vpn-tailscale"]])}
                className="og-btn og-btn-primary og-btn-sm"
              >
                Save Tailscale Settings
              </button>
            </div>
          </div>

          <div className="space-y-1.5 border-t border-rule pt-3">
            <div className="text-xs font-semibold text-ink">Peers ({arr(tsSt.peers).length})</div>
            {arr(tsSt.peers).slice(0, 10).map((p, idx) => (
              <div key={idx} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-1.5 text-xs">
                <span className="truncate font-mono text-ink">{s(p.hostName, NO_DATA)}</span>
                <StatusPill tone={p.online ? "good" : "neutral"}>{p.online ? "Online" : "Offline"}</StatusPill>
              </div>
            ))}
          </div>
        </div>
      )}

      {mode === "cloudflared" && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {!cloudflared.installed ? (
              <button type="button" disabled={busy === "cf-inst"} onClick={() => void act("cf-inst", () => installCloudflared({}), "Cloudflared install started", [["vpn-cloudflared"]])} className="og-btn og-btn-primary og-btn-sm">Install cloudflared</button>
            ) : (
              <button type="button" disabled={busy === "cf-svc"} onClick={() => void act("cf-svc", () => setCloudflaredService({ action: cfSvc.running ? "restart" : "start" }), "Cloudflared service updated", [["vpn-cloudflared"]])} className="og-btn og-btn-sm">{cfSvc.running ? "Restart" : "Start"}</button>
            )}
          </div>

          <div className="space-y-2.5">
            <label className="block space-y-1 text-xs"><span className="text-muted">Tunnel Token (leave blank to keep existing)</span><input type="password" value={cfToken} onChange={(e) => setCfToken(e.target.value)} placeholder="eyJhIjoi..." className="og-input font-mono" /></label>
            <div className="grid grid-cols-2 gap-2.5">
              <label className="space-y-1 text-xs"><span className="text-muted">Protocol</span><select value={cfProtocol} onChange={(e) => setCfProtocol(e.target.value)} className="og-input font-mono"><option value="auto">auto</option><option value="quic">quic</option><option value="http2">http2</option></select></label>
              <label className="space-y-1 text-xs"><span className="text-muted">Edge IP Version</span><select value={cfEdgeIp} onChange={(e) => setCfEdgeIp(e.target.value)} className="og-input font-mono"><option value="auto">auto</option><option value="4">IPv4 only</option><option value="6">IPv6 only</option></select></label>
            </div>
            <label className="block space-y-1 text-xs"><span className="text-muted">Loopback IP (optional)</span><input value={cfLoopback} onChange={(e) => setCfLoopback(e.target.value)} placeholder="127.0.0.1" className="og-input font-mono" /></label>
            <label className="flex items-center gap-2 text-xs text-ink"><input type="checkbox" checked={cfAutostart} onChange={(e) => setCfAutostart(e.target.checked)} />Start automatically at boot</label>
            <div className="flex justify-end">
              <button
                type="button"
                disabled={busy === "cf-save"}
                onClick={() =>
                  void act(
                    "cf-save",
                    () =>
                      saveCloudflaredConfig({
                        ...(cfToken.trim() ? { tunnelToken: cfToken.trim() } : {}),
                        protocol: cfProtocol,
                        edgeIpVersion: cfEdgeIp,
                        loopbackIp: cfLoopback.trim(),
                        autostart: cfAutostart,
                      }),
                    "Cloudflared config saved",
                    [["vpn-cloudflared"]]
                  )
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                Save Config
              </button>
            </div>
          </div>

          {cloudflared.installed ? (
            <div className="border-t border-rule pt-3">
              <button
                type="button"
                disabled={busy === "cf-rm"}
                onClick={() => void act("cf-rm", () => removeCloudflared({ deleteBinary: false }), "Cloudflared removed", [["vpn-cloudflared"]])}
                className="og-btn og-btn-danger og-btn-sm"
              >
                Remove cloudflared
              </button>
            </div>
          ) : null}
        </div>
      )}

      {mode === "warp" && (
        <div className="space-y-4">
          <QueryErrorBanner title="WARP account check failed" error={warpAccQ.error} onRetry={() => void warpAccQ.refetch()} />
          <div className="flex flex-wrap gap-2">
            <button type="button" disabled={busy === "w-reg"} onClick={() => void act("w-reg", () => registerWarp({}), "WARP device registered", [["vpn-warp"], ["vpn-warp-account"]])} className="og-btn og-btn-sm">Register Consumer</button>
            <button type="button" disabled={busy === "w-inst"} onClick={() => void act("w-inst", () => installWarp({}), "WARP interface installed", [["vpn-warp"]])} className="og-btn og-btn-sm">Install Interface</button>
            <button type="button" disabled={busy === "w-conn"} onClick={() => void act("w-conn", () => setWarpConnection({ action: warpIf.up ? "down" : "up" }), `WARP ${warpIf.up ? "down" : "up"}`, [["vpn-warp"]])} className="og-btn og-btn-primary og-btn-sm">{warpIf.up ? "Disconnect" : "Connect"}</button>
          </div>

          <div className="space-y-2.5 rounded-xl border border-rule bg-fill/50 p-3">
            <div className="text-xs font-semibold text-ink">Routing Policy</div>
            <div className="grid grid-cols-3 gap-2">
              <label className="space-y-1 text-xs"><span className="text-muted">Mode</span><select value={warpMode} onChange={(e) => setWarpMode(e.target.value)} className="og-input font-mono"><option value="off">off</option><option value="modem">modem</option><option value="lan">lan</option></select></label>
              <label className="space-y-1 text-xs"><span className="text-muted">MTU</span><input value={warpMtu} onChange={(e) => setWarpMtu(e.target.value)} className="og-input font-mono tabular" /></label>
              <label className="space-y-1 text-xs"><span className="text-muted">Keepalive (s)</span><input value={warpKeepalive} onChange={(e) => setWarpKeepalive(e.target.value)} className="og-input font-mono tabular" /></label>
            </div>
            <label className="block space-y-1 text-xs"><span className="text-muted">Endpoint Override</span><input value={warpEndpoint} onChange={(e) => setWarpEndpoint(e.target.value)} placeholder="engage.cloudflareclient.com:2408" className="og-input font-mono" /></label>
            <div className="flex flex-wrap justify-end gap-1.5">
              <button
                type="button"
                disabled={busy === "w-if"}
                onClick={() =>
                  void act(
                    "w-if",
                    () =>
                      installWarp({
                        mtu: Number(warpMtu) || 1280,
                        keepalive: Number(warpKeepalive) || 25,
                        endpoint: warpEndpoint.trim(),
                      }),
                    "WARP WireGuard interface updated",
                    [["vpn-warp"]]
                  )
                }
                className="og-btn og-btn-sm"
              >
                Apply MTU &amp; Endpoint
              </button>
              <button
                type="button"
                disabled={busy === "w-pol"}
                onClick={() => void act("w-pol", () => saveWarpPolicy({ mode: warpMode }), "WARP routing policy saved", [["vpn-warp"]])}
                className="og-btn og-btn-primary og-btn-sm"
              >
                Save Policy
              </button>
            </div>
          </div>

          <div className="space-y-2 border-t border-rule pt-3">
            <div className="text-xs font-semibold text-ink">WARP+ License / Zero Trust Teams</div>
            <div className="flex gap-1.5">
              <input value={warpLicense} onChange={(e) => setWarpLicenseKey(e.target.value)} placeholder="WARP+ license key" className="og-input font-mono" />
              <button type="button" disabled={busy === "w-lic" || !warpLicense.trim()} onClick={() => void act("w-lic", () => setWarpLicense({ licenseKey: warpLicense.trim() }), "WARP+ license applied", [["vpn-warp"], ["vpn-warp-account"]])} className="og-btn og-btn-sm shrink-0">Apply Key</button>
            </div>
            <div className="grid grid-cols-3 gap-1.5">
              <input value={warpTeam} onChange={(e) => setWarpTeam(e.target.value)} placeholder="Team org" className="og-input font-mono" />
              <input type="password" value={warpTeamToken} onChange={(e) => setWarpTeamToken(e.target.value)} placeholder="JWT / token" className="og-input font-mono" />
              <button type="button" disabled={busy === "w-team" || !warpTeam.trim()} onClick={() => void act("w-team", () => setWarpTeams({ team: warpTeam.trim(), ...(warpTeamToken.trim() ? { teamToken: warpTeamToken.trim() } : {}) }), "Zero Trust enrolled", [["vpn-warp"], ["vpn-warp-account"]])} className="og-btn og-btn-sm">Enroll Team</button>
            </div>
          </div>

          <div className="border-t border-rule pt-3">
            <button
              type="button"
              disabled={busy === "w-rm"}
              onClick={() => void act("w-rm", () => removeWarp({}), "WARP removed", [["vpn-warp"]])}
              className="og-btn og-btn-danger og-btn-sm"
            >
              Remove WARP Interface
            </button>
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
