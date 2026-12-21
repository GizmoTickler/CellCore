import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { CloudflaredSheet } from "./CloudflaredSheet";
import { TailscaleSheet } from "./TailscaleSheet";
import { useCloudflared, useTailscale, useWarp } from "./use-tunnels";
import { WarpSheet } from "./WarpSheet";

export type TunnelMode = "tailscale" | "cloudflared" | "warp";

const TITLE: Record<TunnelMode, string> = { tailscale: "Tailscale", cloudflared: "Cloudflare Tunnel", warp: "Cloudflare WARP" };

/**
 * The settings sheet of one tunnel. A form is mounted only once its data has arrived, so it never
 * shows made-up defaults, and it stays mounted through refetches, so typing is never lost.
 */
export function TunnelInspectorSheet({ mode, onClose }: { mode: TunnelMode | null; onClose: () => void }) {
  const ts = useTailscale();
  const cf = useCloudflared();
  const warp = useWarp();
  const q = mode === "cloudflared" ? cf : mode === "warp" ? warp : ts;
  return (
    <InspectorSheet open={mode != null} onClose={onClose} title={TITLE[mode ?? "tailscale"]} widthClass="md:w-[500px] lg:w-[540px]">
      <QueryErrorBanner title="Status unavailable" error={q.error} onRetry={() => void q.refetch()} className="mb-4" />
      {!q.data && !q.error && <p className="text-xs text-muted">Loading…</p>}
      {mode === "tailscale" && ts.data && <TailscaleSheet data={ts.data} />}
      {mode === "cloudflared" && cf.data && <CloudflaredSheet data={cf.data} />}
      {mode === "warp" && warp.data && <WarpSheet data={warp.data} />}
    </InspectorSheet>
  );
}
