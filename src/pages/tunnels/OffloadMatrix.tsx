import { ScrollTableWrap, StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import { NO_DATA } from "@/lib/format";
import type { CloudflaredView, TailscaleView, WarpView } from "./types";

const IPA: Record<string, [string, PillTone]> = {
  ipa_active: ["Hardware offload active", "good"],
  ipa_dma_ready: ["Hardware offload ready", "accent"],
  sw_flowtable: ["Software fast path", "neutral"],
  sw_routed: ["CPU routed", "warn"],
};

export function OffloadMatrix({
  ts, cf, warp, wgFull, ipaState, bypassed,
}: {
  ts?: TailscaleView;
  cf?: CloudflaredView;
  warp?: WarpView;
  /** The WireGuard tunnel that takes all traffic, if one is up. */
  wgFull?: string;
  ipaState?: string;
  bypassed: boolean;
}) {
  const exitNode = ts?.status?.exitNodeInUse ?? null;
  const [label, tone] = bypassed ? (["Hardware offload bypassed", "warn"] as const) : (IPA[ipaState ?? ""] ?? (["Offload unknown", "neutral"] as const));
  const lan = warp?.policy.mode === "lan" && warp.interface.up;
  const rows: Array<[name: string, route: string, keeps: boolean, state: string, tone: PillTone]> = [
    [
      "Cloudflare Tunnel",
      "Not changed",
      true,
      !cf ? NO_DATA : cf.metrics.connected ? `${cf.metrics.haConnections} links` : cf.service.running ? "Connecting" : "Stopped",
      cf?.metrics.connected ? "good" : "neutral",
    ],
    [
      "Tailscale, no exit node",
      "Tailnet only",
      true,
      !ts ? NO_DATA : ts.service.running ? (ts.status?.backendState ?? "Running") : "Stopped",
      ts?.service.running && !exitNode ? "good" : "neutral",
    ],
    ["Tailscale exit node", "Taken over", false, !ts ? NO_DATA : (exitNode ?? "Not in use"), exitNode ? "warn" : "neutral"],
    ["WARP for LAN traffic", "Taken over", false, !warp ? NO_DATA : lan ? "In use" : "Not in use", lan ? "warn" : "neutral"],
    ["WireGuard full tunnel", "Taken over", false, wgFull ?? "Not in use", wgFull ? "warn" : "neutral"],
  ];
  return (
    <StudioCard
      title="Default route and hardware offload"
      subtitle="A tunnel that takes over the default route moves forwarding from hardware to the CPU."
      badge={
        <StatusPill tone={tone} dot>
          {label}
        </StatusPill>
      }
    >
      <ScrollTableWrap label="How each tunnel affects routing and offload">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-rule bg-fill/60 text-[11px] text-muted">
            <tr>
              {["Tunnel", "Default route", "Offload", "State"].map((h) => (
                <th key={h} scope="col" className={`px-3 py-2 ${h === "Default route" ? "hidden sm:table-cell" : ""}`}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-rule">
            {rows.map(([name, route, keeps, state, stateTone]) => (
              <tr key={name}>
                <td className="px-3 py-2 font-medium text-ink">{name}</td>
                <td className={`hidden px-3 py-2 sm:table-cell ${keeps ? "text-ink-2" : "text-warn-ink"}`}>{route}</td>
                <td className="px-3 py-2">
                  <StatusPill tone={keeps ? "good" : "warn"}>{keeps ? "Kept" : "Bypassed"}</StatusPill>
                </td>
                <td className="px-3 py-2">
                  <StatusPill tone={stateTone}>{state}</StatusPill>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollTableWrap>
    </StudioCard>
  );
}
