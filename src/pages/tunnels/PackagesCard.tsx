import { useEffect, useRef } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Package } from "lucide-react";
import { QueryErrorBanner } from "@/components/ui";
import { StudioCard } from "@/components/shell/OrbitalPrimitives";
import { JobReport } from "./parts";
import { CF_KEY, packageJob, TS_KEY, usePackages, useTunnelAction, WARP_KEY } from "./use-tunnels";

const PURPOSE: Record<string, string> = {
  "tailscale-tiny": "Tailscale",
  wgcf: "WARP+ license keys and account details",
  "wireguard-tools": "Only the wg command for the command line; CellCore does not need it",
  "kmod-wireguard": "Only for firmware without WireGuard in its kernel",
};

export function PackagesCard() {
  const qc = useQueryClient();
  const { busy, run } = useTunnelAction();
  const pkgQ = usePackages();
  const job = pkgQ.data?.job?.job;
  const running = job?.state === "running";
  const wasRunning = useRef(false);

  // A finished install changes what the tunnel cards can do.
  useEffect(() => {
    if (wasRunning.current && !running) for (const queryKey of [TS_KEY, CF_KEY, WARP_KEY]) void qc.invalidateQueries({ queryKey });
    wasRunning.current = running;
  }, [running, qc]);

  return (
    <StudioCard title="VPN packages" subtitle="Install or upgrade the programs the tunnels use">
      <div className="space-y-2">
        <QueryErrorBanner title="VPN packages unavailable" error={pkgQ.error} onRetry={() => void pkgQ.refetch()} />
        {(pkgQ.data?.packages ?? []).map(({ name, installed }) => {
          const action = installed ? "upgrade" : "install";
          return (
            <div key={name} className="flex items-center justify-between gap-2 rounded-xl border border-rule bg-raised/60 px-3 py-2 text-xs">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 font-mono font-semibold text-ink">
                  <Package className="h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
                  <span className="truncate">{name}</span>
                </div>
                {PURPOSE[name] && <div className="text-[11px] text-muted">{PURPOSE[name]}</div>}
                <div className="font-mono text-[11px] text-muted">{installed ?? "Not installed"}</div>
              </div>
              <button
                type="button"
                disabled={busy != null || running}
                onClick={() => void packageJob(run, name, action)}
                aria-label={`${installed ? "Upgrade" : "Install"} ${name}`}
                className="og-btn og-btn-sm"
              >
                {running && job.package === name ? "Working…" : installed ? "Upgrade" : "Install"}
              </button>
            </div>
          );
        })}
        <JobReport report={pkgQ.data?.job} />
      </div>
    </StudioCard>
  );
}
