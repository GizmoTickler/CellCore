import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { KeyRound, Plus } from "lucide-react";
import { getWireGuardStatus, mutateWireGuard, type WireGuardTunnelView } from "@/lib/api";
import { CopyButton, QueryErrorBanner } from "@/components/ui";
import { StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { Disclosure } from "./parts";
import { useTunnelAction } from "./use-tunnels";
import { WireGuardEditorSheet } from "./WireGuardEditorSheet";
import { WireGuardImportForm } from "./WireGuardImportForm";
import { WireGuardTunnelCard } from "./WireGuardTunnelCard";

export function WireGuardPanel() {
  const { busy, run } = useTunnelAction();
  const wgQ = useQuery({ queryKey: ["vpn-wireguard"], queryFn: getWireGuardStatus, refetchInterval: 15_000 });
  const [keys, setKeys] = useState<{ publicKey: string; privateKey: string } | null>(null);
  const [editing, setEditing] = useState<WireGuardTunnelView | "new" | null>(null);

  const data = wgQ.data;
  const tunnels = data?.tunnels ?? [];
  const usedIds = tunnels.map((t) => t.id);
  const freeIds = (data?.validIds ?? []).filter((id) => !usedIds.includes(id));

  async function generate() {
    const res = await run("keygen", () => mutateWireGuard({ action: "generate_keypair" }), "Key pair generated", []);
    if (res?.publicKey && res.privateKey) setKeys({ publicKey: res.publicKey, privateKey: res.privateKey });
  }

  return (
    <StudioCard
      title="WireGuard"
      subtitle="Up to four tunnels, wg0 to wg3"
      badge={
        <StatusPill tone={!data ? "neutral" : data.kernelAvailable ? "good" : "warn"} dot>
          {!data ? "Checking" : data.kernelAvailable ? "Kernel support" : "No kernel support"}
        </StatusPill>
      }
      action={
        <>
          <button type="button" disabled={busy === "keygen"} onClick={() => void generate()} className="og-btn og-btn-sm">
            <KeyRound className="h-3.5 w-3.5" aria-hidden />
            Key pair
          </button>
          <button type="button" disabled={!data || freeIds.length === 0} onClick={() => setEditing("new")} className="og-btn og-btn-primary og-btn-sm">
            <Plus className="h-3.5 w-3.5" aria-hidden />
            New tunnel
          </button>
        </>
      }
    >
      <div className="space-y-3">
        <QueryErrorBanner title="WireGuard status unavailable" error={wgQ.error} onRetry={() => void wgQ.refetch()} />
        {keys && (
          <div className="space-y-2 rounded-xl border border-accent/35 bg-accent-soft/40 p-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-ink">New key pair, shown once and not stored</span>
              <button type="button" onClick={() => setKeys(null)} className="og-btn og-btn-ghost og-btn-sm">
                Dismiss
              </button>
            </div>
            {(["publicKey", "privateKey"] as const).map((k) => (
              <div key={k} className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[11px] text-ink-2">{k === "publicKey" ? "Public key" : "Private key"}</div>
                  <div className="break-all font-mono text-[11px] text-ink">{keys[k]}</div>
                </div>
                <CopyButton value={keys[k]} label={k === "publicKey" ? "Copy public key" : "Copy private key"} />
              </div>
            ))}
          </div>
        )}
        {data && tunnels.length === 0 && <p className="rounded-xl border border-rule bg-fill/50 p-3 text-xs text-muted">No tunnels yet. Create one, or import a configuration file.</p>}
        {tunnels.map((t) => (
          <WireGuardTunnelCard key={t.id} tunnel={t} onEdit={() => setEditing(t)} />
        ))}
        {data && (
          <Disclosure title="Import a configuration file">
            <WireGuardImportForm ids={data.validIds} usedIds={usedIds} />
          </Disclosure>
        )}
      </div>
      {editing && (
        <WireGuardEditorSheet
          key={editing === "new" ? "new" : editing.id}
          tunnel={editing === "new" ? null : editing}
          freeIds={freeIds}
          onClose={() => setEditing(null)}
        />
      )}
    </StudioCard>
  );
}
