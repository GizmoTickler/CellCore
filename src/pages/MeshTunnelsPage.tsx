import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Globe, Power, Sliders } from "lucide-react";
import { getPhyCapacity, setCloudflaredService, setTailscaleService, setWarpConnection } from "@/lib/api";
import { formatAgo, formatBytes, NO_DATA } from "@/lib/format";
import { Callout, QueryErrorBanner } from "@/components/ui";
import { MetricTile, StatusPill, StudioCard, StudioSplit } from "@/components/shell/OrbitalPrimitives";
import { useSubRoute } from "@/stores/route-store";
import { OffloadMatrix } from "./tunnels/OffloadMatrix";
import { PackagesCard } from "./tunnels/PackagesCard";
import { TunnelInspectorSheet, type TunnelMode } from "./tunnels/TunnelInspectorSheet";
import { CF_KEY, TS_KEY, useCloudflared, useTailscale, useTunnelAction, useWarp, useWireGuard, WARP_KEY, warpAnswers } from "./tunnels/use-tunnels";
import { WireGuardPanel } from "./tunnels/WireGuardPanel";

const WARP_MODE = { off: "no traffic", modem: "gateway traffic", lan: "gateway and LAN" } as const;
const ACCOUNT = { consumer: "Consumer", teams: "Zero Trust" } as const;

export function MeshTunnelsPage() {
  const [subRoute] = useSubRoute("/tunnels", ["overview", "tailscale", "cloudflared", "warp"] as const, "overview");
  const [sheet, setSheet] = useState<TunnelMode | null>(null);
  const { busy, run } = useTunnelAction();

  useEffect(() => {
    if (subRoute !== "overview") setSheet(subRoute);
  }, [subRoute]);

  const tsQ = useTailscale();
  const cfQ = useCloudflared();
  const warpQ = useWarp();
  const wgFull = useWireGuard().data?.tunnels.find((t) => t.up && t.routingMode === "full_tunnel");
  const phyQ = useQuery({ queryKey: ["phy-capacity"], queryFn: getPhyCapacity, refetchInterval: 30_000 });

  const ts = tsQ.data;
  const cf = cfQ.data;
  const warp = warpQ.data;
  const exitNode = ts?.status?.exitNodeInUse ?? null;
  const bypassed = exitNode != null || (warp?.policy.mode === "lan" && warp.interface.up) || wgFull != null;

  const configure = (mode: TunnelMode, name: string) => (
    <button type="button" onClick={() => setSheet(mode)} aria-label={`Configure ${name}`} className="og-btn og-btn-primary og-btn-sm">
      <Sliders className="h-3.5 w-3.5" aria-hidden />
      Configure
    </button>
  );
  const power = (name: string, key: string[], running: boolean | undefined, installed: boolean | undefined, send: (b: { action: string }) => Promise<unknown>) => (
    <button
      type="button"
      disabled={busy != null || !installed}
      aria-label={`${running ? "Stop" : "Start"} ${name}`}
      onClick={() => void run(name, () => send({ action: running ? "stop" : "start" }), `${name} ${running ? "stopped" : "started"}`, [key])}
      className="og-btn og-btn-sm"
    >
      <Power className="h-3.5 w-3.5" aria-hidden />
      {running ? "Stop" : "Start"}
    </button>
  );

  const mainCol = (
    <>
      <QueryErrorBanner
        title="Tunnel status unavailable"
        error={tsQ.error ?? cfQ.error ?? warpQ.error}
        onRetry={() => {
          void tsQ.refetch();
          void cfQ.refetch();
          void warpQ.refetch();
        }}
      />
      <OffloadMatrix ts={ts} cf={cf} warp={warp} wgFull={wgFull?.id} ipaState={phyQ.data?.ipaState} bypassed={Boolean(bypassed)} />

      <StudioCard
        title="Tailscale"
        subtitle={ts?.status?.tailnet ? `Tailnet ${ts.status.tailnet}` : "Private mesh network and subnet router"}
        badge={
          <StatusPill tone={ts?.service.running ? "good" : "neutral"} dot>
            {!ts ? "Checking" : !ts.installed ? "Not installed" : ts.service.running ? (ts.status?.backendState ?? "Running") : "Stopped"}
          </StatusPill>
        }
        action={
          <>
            {power("Tailscale", TS_KEY, ts?.service.running, ts?.installed, setTailscaleService)}
            {configure("tailscale", "Tailscale")}
          </>
        }
      >
        {ts && ts.warnings.length > 0 && (
          <Callout tone="warn" className="mb-3">
            {ts.warnings.join(" ")}
          </Callout>
        )}
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="Node IP" value={ts?.status?.selfNode?.ips[0] ?? NO_DATA} mono />
          <MetricTile label="Peers online" value={ts?.status ? `${ts.status.peers.filter((p) => p.online).length}/${ts.status.peers.length}` : NO_DATA} />
          <MetricTile label="Exit node" value={ts ? (exitNode ?? "None") : NO_DATA} mono />
          <MetricTile label="Starts at boot" value={ts ? (ts.service.enabledAtBoot ? "Yes" : "No") : NO_DATA} />
        </div>
      </StudioCard>

      <StudioCard
        title="Cloudflare Tunnel"
        subtitle="Remote access without open inbound ports"
        badge={
          <StatusPill tone={cf?.metrics.connected ? "good" : cf?.service.running ? "warn" : "neutral"} dot>
            {!cf ? "Checking" : !cf.installed ? "Not installed" : cf.metrics.connected ? "Connected" : cf.service.running ? "Connecting" : "Stopped"}
          </StatusPill>
        }
        action={
          <>
            {power("Cloudflare Tunnel", CF_KEY, cf?.service.running, cf?.installed, setCloudflaredService)}
            {configure("cloudflared", "Cloudflare Tunnel")}
          </>
        }
      >
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="Connections" value={cf?.service.running ? cf.metrics.haConnections : NO_DATA} tone={cf?.metrics.connected ? "good" : "neutral"} />
          <MetricTile label="Token" value={cf ? (cf.tokenConfigured ? "Stored" : "Not set") : NO_DATA} />
          <MetricTile label="Edge locations" value={cf?.metrics.edgeLocations.join(", ") || NO_DATA} mono />
          <MetricTile label="Requests" value={cf?.service.running ? cf.metrics.totalRequests.toLocaleString() : NO_DATA} />
        </div>
      </StudioCard>

      <StudioCard
        title="Cloudflare WARP"
        subtitle="Encrypted outbound tunnel for the gateway or the whole LAN"
        badge={
          <StatusPill tone={warp?.interface.up ? (warp.policy.failingBack || !warpAnswers(warp) ? "warn" : "good") : "neutral"} dot>
            {!warp ? "Checking" : !warp.interface.installed ? "Not installed" : !warp.interface.up ? "Down" : warpAnswers(warp) ? `Up, ${WARP_MODE[warp.policy.mode]}` : "Up, no answer"}
          </StatusPill>
        }
        action={
          <>
            <button
              type="button"
              disabled={busy != null || !warp?.interface.installed}
              aria-label={`${warp?.interface.up ? "Disconnect" : "Connect"} WARP`}
              onClick={() => void run("warp", () => setWarpConnection({ action: warp?.interface.up ? "down" : "up" }), warp?.interface.up ? "WARP disconnected" : "WARP connected", [WARP_KEY])}
              className="og-btn og-btn-sm"
            >
              <Globe className="h-3.5 w-3.5" aria-hidden />
              {warp?.interface.up ? "Disconnect" : "Connect"}
            </button>
            {configure("warp", "WARP")}
          </>
        }
      >
        {warp && warp.warnings.length > 0 && (
          <Callout tone="warn" className="mb-3">
            {warp.warnings.join(" ")}
          </Callout>
        )}
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="Account" value={!warp ? NO_DATA : warp.account.kind ? ACCOUNT[warp.account.kind] : "None"} />
          <MetricTile label="Endpoint" value={warp?.interface.endpoint ?? NO_DATA} mono />
          <MetricTile label="Received / sent" value={`${formatBytes(warp?.interface.rxBytes, 1)} / ${formatBytes(warp?.interface.txBytes, 1)}`} mono />
          <MetricTile label="Handshake" value={formatAgo(warp?.interface.handshakeAge)} />
        </div>
      </StudioCard>

      <WireGuardPanel />
    </>
  );

  return (
    <div className="space-y-4">
      <StudioSplit main={mainCol} inspector={<PackagesCard />} />
      <TunnelInspectorSheet mode={sheet} onClose={() => setSheet(null)} />
    </div>
  );
}
