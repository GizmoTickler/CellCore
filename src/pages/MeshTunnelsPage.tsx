import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Cloud, Globe, Layers, Package, Power, ShieldAlert, Sliders } from "lucide-react";
import {
  getCloudflaredStatus,
  getPhyCapacity,
  getTailscaleStatus,
  getVpnPackages,
  getWarpStatus,
  runVpnPackageAction,
  setCloudflaredService,
  setTailscaleService,
  setWarpConnection,
} from "@/lib/api";
import { formatBytes, NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { MetricTile, ScrollTableWrap, StatusPill, StudioCard, StudioSplit } from "@/components/shell/OrbitalPrimitives";
import { useSubRoute } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { TunnelInspectorSheet, type TunnelMode } from "./tunnels/TunnelInspectorSheet";
import { WireGuardPanel } from "./tunnels/WireGuardPanel";

type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = NO_DATA): string => (typeof v === "string" && v.trim() ? v : fb);
const n = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

export function MeshTunnelsPage() {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [subRoute] = useSubRoute("/tunnels", ["overview", "tailscale", "cloudflared", "warp"] as const, "overview");
  const [busy, setBusy] = useState<string | null>(null);
  const [sheet, setSheet] = useState<TunnelMode | null>(null);

  useEffect(() => {
    if (subRoute === "tailscale" || subRoute === "cloudflared" || subRoute === "warp") {
      setSheet(subRoute);
    }
  }, [subRoute]);

  const tsQ = useQuery({ queryKey: ["vpn-tailscale"], queryFn: () => getTailscaleStatus<Rec>(), refetchInterval: 15_000 });
  const cfQ = useQuery({ queryKey: ["vpn-cloudflared"], queryFn: () => getCloudflaredStatus<Rec>(), refetchInterval: 15_000 });
  const warpQ = useQuery({ queryKey: ["vpn-warp"], queryFn: () => getWarpStatus<Rec>(), refetchInterval: 15_000 });
  const pkgQ = useQuery({ queryKey: ["vpn-packages"], queryFn: () => getVpnPackages<Rec>(), refetchInterval: 20_000 });
  const phyQ = useQuery({ queryKey: ["phy-capacity"], queryFn: getPhyCapacity, refetchInterval: 30_000 });

  const ts = rec(tsQ.data);
  const tsSvc = rec(ts.service);
  const tsSt = rec(ts.status);
  const tsSelf = rec(tsSt.selfNode);
  const tsPeers = arr(tsSt.peers);
  const tsExitActive = Boolean(tsSt.exitNodeInUse);

  const cf = rec(cfQ.data);
  const cfSvc = rec(cf.service);
  const cfMet = rec(cf.metrics);

  const warp = rec(warpQ.data);
  const warpIf = rec(warp.interface);
  const warpPol = rec(warp.policy);
  const warpMode = s(warpPol.mode, "off");
  const warpLanActive = warpMode === "lan" && Boolean(warpIf.up);

  const ipaBypassed = warpLanActive || tsExitActive;
  const ipaState = phyQ.data?.ipaState;
  const ipaBadge = ipaBypassed
    ? { label: "IPA Hardware Bypassed", tone: "warn" as const }
    : ipaState === "ipa_active"
      ? { label: "IPA Hardware Active", tone: "good" as const }
      : ipaState === "ipa_dma_ready"
        ? { label: "IPA DMA Ready", tone: "accent" as const }
        : ipaState === "sw_flowtable"
          ? { label: "Flowtable Fast-Path", tone: "neutral" as const }
          : ipaState === "sw_routed"
            ? { label: "CPU Routed (No IPA)", tone: "warn" as const }
            : { label: "IPA State Unknown", tone: "neutral" as const };

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string, invalidate: string[][]) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      for (const k of invalidate) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      push("Tunnel action failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const mainCol = (
    <>
      <QueryErrorBanner
        title="Tunnel telemetry error"
        error={tsQ.error ?? cfQ.error ?? warpQ.error}
        onRetry={() => {
          void tsQ.refetch();
          void cfQ.refetch();
          void warpQ.refetch();
        }}
      />

      <StudioCard
        title="Default-Route & Hardware-Offload Mutual-Exclusion Matrix"
        subtitle="IPAv5.5 hardware NAT requires direct rmnet_data* <-> eth0 forwarding; full-tunnel exit routing shifts flows to CPU."
        badge={
          <StatusPill tone={ipaBadge.tone} dot>
            {ipaBadge.label}
          </StatusPill>
        }
      >
        <ScrollTableWrap label="Offload mutual-exclusion matrix">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-rule bg-fill/60 text-[11px] uppercase tracking-[0.04em] text-muted">
              <tr>
                <th className="px-3 py-2">Tunnel / Mode</th>
                <th className="px-3 py-2">Default Route</th>
                <th className="px-3 py-2">IPAv5.5 HW NAT</th>
                <th className="px-3 py-2">Current State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-rule">
              <tr>
                <td className="px-3 py-2 font-medium text-ink">Cloudflare Tunnel (cloudflared)</td>
                <td className="px-3 py-2 text-ink-2">No (ingress only)</td>
                <td className="px-3 py-2">
                  <StatusPill tone="good">Preserved</StatusPill>
                </td>
                <td className="px-3 py-2">
                  <StatusPill tone={cfMet.connected ? "good" : "neutral"}>
                    {cfMet.connected ? `${n(cfMet.haConnections) ?? 0} HA` : cfSvc.running ? "Starting" : "Stopped"}
                  </StatusPill>
                </td>
              </tr>
              <tr>
                <td className="px-3 py-2 font-medium text-ink">Tailscale Mesh (no exit node)</td>
                <td className="px-3 py-2 text-ink-2">Tailnet /10 only</td>
                <td className="px-3 py-2">
                  <StatusPill tone="good">Preserved</StatusPill>
                </td>
                <td className="px-3 py-2">
                  <StatusPill tone={tsSvc.running && !tsExitActive ? "good" : "neutral"}>
                    {tsSvc.running ? s(tsSt.backendState, "Running") : "Stopped"}
                  </StatusPill>
                </td>
              </tr>
              <tr>
                <td className="px-3 py-2 font-medium text-ink">Tailscale Exit Node</td>
                <td className="px-3 py-2 text-warn-ink">Overrides 0.0.0.0/0</td>
                <td className="px-3 py-2">
                  <StatusPill tone="warn">Bypassed (CPU)</StatusPill>
                </td>
                <td className="px-3 py-2">
                  <StatusPill tone={tsExitActive ? "warn" : "neutral"} mono>
                    {tsExitActive ? s(tsSt.exitNodeInUse) : "Inactive"}
                  </StatusPill>
                </td>
              </tr>
              <tr>
                <td className="px-3 py-2 font-medium text-ink">Cloudflare WARP (LAN mode)</td>
                <td className="px-3 py-2 text-warn-ink">Policy table -&gt; wg0</td>
                <td className="px-3 py-2">
                  <StatusPill tone="warn">Bypassed (CPU)</StatusPill>
                </td>
                <td className="px-3 py-2">
                  <StatusPill tone={warpLanActive ? "warn" : warpIf.up ? "accent" : "neutral"} mono>
                    {warpMode}
                  </StatusPill>
                </td>
              </tr>
            </tbody>
          </table>
        </ScrollTableWrap>
      </StudioCard>

      <StudioCard
        title="Tailscale Mesh VPN"
        subtitle={tsSt.tailnet ? `Tailnet: ${s(tsSt.tailnet)}` : "WireGuard mesh overlay & subnet router"}
        badge={
          <StatusPill tone={tsSvc.running ? "good" : "neutral"} dot>
            {ts.installed ? (tsSvc.running ? s(tsSt.backendState, "Running") : "Stopped") : "Not Installed"}
          </StatusPill>
        }
        action={
          <>
            <button
              type="button"
              disabled={busy === "ts-svc" || !ts.installed}
              onClick={() =>
                void act(
                  "ts-svc",
                  () => setTailscaleService({ action: tsSvc.running ? "stop" : "start" }),
                  `Tailscale ${tsSvc.running ? "stopped" : "started"}`,
                  [["vpn-tailscale"]]
                )
              }
              className="og-btn og-btn-sm"
            >
              <Power className="h-3.5 w-3.5" aria-hidden />
              {tsSvc.running ? "Stop" : "Start"}
            </button>
            <button type="button" onClick={() => setSheet("tailscale")} className="og-btn og-btn-primary og-btn-sm">
              <Sliders className="h-3.5 w-3.5" aria-hidden />
              Configure
            </button>
          </>
        }
      >
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile
            label="Node IP"
            value={Array.isArray(tsSelf.ips) && tsSelf.ips.length > 0 ? String(tsSelf.ips[0]) : NO_DATA}
            mono
          />
          <MetricTile label="Peers Online" value={`${tsPeers.filter((p) => p.online).length}/${tsPeers.length}`} />
          <MetricTile label="Exit Node" value={tsExitActive ? s(tsSt.exitNodeInUse) : "None"} mono />
          <MetricTile label="Version" value={s(tsSt.version)} mono />
        </div>
      </StudioCard>

      <StudioCard
        title="Cloudflare Tunnel (cloudflared)"
        subtitle="Zero-inbound-port HTTPS/SSH ingress via Cloudflare Edge"
        badge={
          <StatusPill tone={cfMet.connected ? "good" : cfSvc.running ? "warn" : "neutral"} dot>
            {cf.installed ? (cfMet.connected ? "Connected" : cfSvc.running ? "Connecting" : "Stopped") : "Not Installed"}
          </StatusPill>
        }
        action={
          <>
            <button
              type="button"
              disabled={busy === "cf-svc" || !cf.installed}
              onClick={() =>
                void act(
                  "cf-svc",
                  () => setCloudflaredService({ action: cfSvc.running ? "stop" : "start" }),
                  `Cloudflared ${cfSvc.running ? "stopped" : "started"}`,
                  [["vpn-cloudflared"]]
                )
              }
              className="og-btn og-btn-sm"
            >
              <Power className="h-3.5 w-3.5" aria-hidden />
              {cfSvc.running ? "Stop" : "Start"}
            </button>
            <button type="button" onClick={() => setSheet("cloudflared")} className="og-btn og-btn-primary og-btn-sm">
              <Cloud className="h-3.5 w-3.5" aria-hidden />
              Configure
            </button>
          </>
        }
      >
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="HA Links" value={n(cfMet.haConnections) ?? 0} tone={cfMet.connected ? "good" : "neutral"} />
          <MetricTile label="Token" value={cf.tokenConfigured ? "Configured" : "Unset"} />
          <MetricTile
            label="Edge PoPs"
            value={Array.isArray(cfMet.edgeLocations) && cfMet.edgeLocations.length > 0 ? cfMet.edgeLocations.join(", ") : NO_DATA}
            mono
          />
          <MetricTile label="Requests" value={n(cfMet.totalRequests)?.toLocaleString() ?? NO_DATA} />
        </div>
      </StudioCard>

      <StudioCard
        title="Cloudflare WARP (wgcf / Zero Trust)"
        subtitle="WireGuard egress tunnel for modem-only or LAN policy routing"
        badge={
          <StatusPill tone={warpIf.up ? (warpPol.usable ? "good" : "warn") : "neutral"} dot mono>
            {warpIf.up ? `UP · ${warpMode}` : "Down"}
          </StatusPill>
        }
        action={
          <>
            <button
              type="button"
              disabled={busy === "warp-conn" || !warpIf.installed}
              onClick={() =>
                void act(
                  "warp-conn",
                  () => setWarpConnection({ action: warpIf.up ? "down" : "up" }),
                  `WARP ${warpIf.up ? "disconnected" : "connected"}`,
                  [["vpn-warp"]]
                )
              }
              className="og-btn og-btn-sm"
            >
              <Globe className="h-3.5 w-3.5" aria-hidden />
              {warpIf.up ? "Disconnect" : "Connect"}
            </button>
            <button type="button" onClick={() => setSheet("warp")} className="og-btn og-btn-primary og-btn-sm">
              <Layers className="h-3.5 w-3.5" aria-hidden />
              Configure
            </button>
          </>
        }
      >
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="Account" value={s(rec(warp.account).kind, "Unregistered")} />
          <MetricTile label="Endpoint" value={s(warpIf.endpoint)} mono />
          <MetricTile label="RX / TX" value={`${formatBytes(n(warpIf.rxBytes))} / ${formatBytes(n(warpIf.txBytes))}`} />
          <MetricTile label="Failbacks" value={n(warpPol.failbacks) ?? 0} />
        </div>
      </StudioCard>

      <WireGuardPanel />
    </>
  );

  const pkgList = arr(pkgQ.data?.packages);
  const inspectorCol = (
    <StudioCard
      title="VPN Runtime Packages"
      subtitle="Install or upgrade tunnel binaries on UBIFS flash"
      badge={
        <StatusPill tone="neutral" mono>
          {pkgList.length} pkgs
        </StatusPill>
      }
    >
      <QueryErrorBanner title="VPN packages unavailable" error={pkgQ.error} onRetry={() => void pkgQ.refetch()} className="mb-3" />
      {pkgList.length === 0 ? (
        <div className="rounded-xl border border-rule bg-fill/50 p-3 text-xs text-muted">
          No managed VPN packages reported by daemon.
        </div>
      ) : (
        <div className="space-y-2">
          {pkgList.map((p) => {
            const name = s(p.name ?? p.package);
            const installed = Boolean(p.installed);
            return (
              <div key={name} className="flex items-center justify-between gap-2 rounded-xl border border-rule bg-raised/60 px-3 py-2 text-xs">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 font-mono font-semibold text-ink">
                    <Package className="h-3.5 w-3.5 text-accent" aria-hidden />
                    <span className="truncate">{name}</span>
                  </div>
                  <div className="font-mono text-[11px] text-muted">{s(p.version, installed ? "installed" : "not installed")}</div>
                </div>
                <button
                  type="button"
                  disabled={busy === `pkg-${name}`}
                  onClick={() =>
                    void act(
                      `pkg-${name}`,
                      () => runVpnPackageAction({ package: name, action: installed ? "remove" : "install" }),
                      `${name} ${installed ? "removal" : "install"} started`,
                      [["vpn-packages"], ["vpn-tailscale"], ["vpn-cloudflared"], ["vpn-warp"]]
                    )
                  }
                  className={`og-btn og-btn-sm ${installed ? "og-btn-danger" : ""}`}
                >
                  {installed ? "Remove" : "Install"}
                </button>
              </div>
            );
          })}
        </div>
      )}
      {ipaBypassed && (
        <div className="mt-3 flex items-start gap-2 rounded-xl border border-warn/40 bg-warn-soft p-2.5 text-xs text-warn-ink">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          <span>Active default-route tunnel is bypassing IPAv5.5 hardware NAT; peak throughput is CPU-bound on Cortex-A55.</span>
        </div>
      )}
    </StudioCard>
  );

  return (
    <div className="space-y-4">
      <StudioSplit main={mainCol} inspector={inspectorCol} />
      <TunnelInspectorSheet
        open={sheet != null}
        mode={sheet ?? "tailscale"}
        tailscale={ts}
        cloudflared={cf}
        warp={warp}
        onClose={() => setSheet(null)}
      />
    </div>
  );
}
