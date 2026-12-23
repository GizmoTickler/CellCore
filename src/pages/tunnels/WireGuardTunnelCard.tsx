import { useState } from "react";
import { FileText, Pencil, Power, Shield } from "lucide-react";
import { deleteWireGuard, toggleWireGuard, type WireGuardTunnelView } from "@/lib/api";
import { CopyButton } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { formatAgo, formatBytes, NO_DATA } from "@/lib/format";
import { DangerAction, Facts } from "./parts";
import { useTunnelAction } from "./use-tunnels";

const REFRESH = [["vpn-wireguard"]];
const shortKey = (key: string) => (!key ? NO_DATA : key.length > 20 ? `${key.slice(0, 12)}…${key.slice(-6)}` : key);

function ExportedConf({ tunnel }: { tunnel: WireGuardTunnelView }) {
  return (
    <div className="mt-2.5 min-w-0 space-y-1.5 rounded-xl border border-rule bg-fill/45 p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="font-semibold text-ink">This gateway's side of the tunnel</span>
        <CopyButton value={tunnel.exportedConf} label="Copy configuration" />
      </div>
      <p className="text-[11px] text-muted">Private and preshared keys are left out. Fill them in before using it elsewhere.</p>
      <pre tabIndex={0} role="region" aria-label={`${tunnel.id} configuration`} className="max-h-44 overflow-auto rounded-lg border border-rule bg-raised p-2 font-mono text-[10px] text-ink-2">
        {tunnel.exportedConf}
      </pre>
    </div>
  );
}

/** WireGuard is silent without traffic, so an old handshake means idle; none at all means no answer. */
function linkState(t: WireGuardTunnelView): ["good" | "warn" | "neutral", string] {
  if (!t.up) return t.enabled ? ["warn", "On, not up"] : ["neutral", "Off"];
  const ages = t.peers.map((p) => p.handshakeAge).filter((a): a is number => a != null);
  if (!ages.length) return ["warn", "No answer yet"];
  return Math.min(...ages) <= 180 ? ["good", "Up"] : ["neutral", "Idle"];
}

export function WireGuardTunnelCard({ tunnel: t, onEdit }: { tunnel: WireGuardTunnelView; onEdit: () => void }) {
  const { busy, run } = useTunnelAction();
  const [showConf, setShowConf] = useState(false);
  const port = t.listenPort || t.liveListenPort;
  const state = linkState(t);
  return (
    <div className="rounded-xl border border-rule bg-raised/60 p-3 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <Shield className="h-3.5 w-3.5 text-accent" aria-hidden />
        <span className="font-mono font-semibold text-ink">{t.id}</span>
        {t.name && t.name !== t.id && <span className="min-w-0 break-words font-medium text-ink-2">{t.name}</span>}
        <StatusPill tone={state[0]} dot>{state[1]}</StatusPill>
        <StatusPill tone={t.routingMode === "full_tunnel" ? "warn" : "neutral"}>{t.routingMode === "full_tunnel" ? "Full tunnel" : "Split"}</StatusPill>
        <StatusPill>{t.masquerade === false ? "Routed" : "NAT"}</StatusPill>
      </div>
      <div className="mt-2 flex flex-wrap items-start gap-1.5">
        <button type="button" disabled={busy != null} onClick={onEdit} aria-label={`Edit ${t.id}`} className="og-btn og-btn-sm">
          <Pencil className="h-3.5 w-3.5" aria-hidden />
          Edit
        </button>
        <button
          type="button"
          disabled={busy != null}
          onClick={() => void run("toggle", () => toggleWireGuard(t.id, !t.enabled), `${t.id} turned ${t.enabled ? "off" : "on"}`, REFRESH)}
          aria-label={`Turn ${t.enabled ? "off" : "on"} ${t.id}`}
          className="og-btn og-btn-sm"
        >
          <Power className="h-3.5 w-3.5" aria-hidden />
          Turn {t.enabled ? "off" : "on"}
        </button>
        {t.exportedConf && (
          <button type="button" onClick={() => setShowConf(!showConf)} aria-expanded={showConf} className="og-btn og-btn-sm">
            <FileText className="h-3.5 w-3.5" aria-hidden />
            Configuration
          </button>
        )}
        <DangerAction
          label={`Delete ${t.id}`}
          confirmLabel="Delete tunnel"
          description={`Deletes ${t.id} and its private key. The key cannot be recovered.`}
          busy={busy === "delete"}
          onConfirm={() => run("delete", () => deleteWireGuard(t.id), `${t.id} deleted`, REFRESH)}
        />
      </div>

      <div className="mt-3">
        <Facts
          rows={[
            [
              "Public key",
              <span key="k" className="flex items-center gap-1">
                <span className="truncate" title={t.publicKey}>{shortKey(t.publicKey)}</span>
                <CopyButton value={t.publicKey} />
              </span>,
            ],
            ["Addresses", t.addresses.join(", ")],
            ["Received / sent", `${formatBytes(t.rxBytes)} / ${formatBytes(t.txBytes)}`],
            ["Listen port / MTU", `${port || NO_DATA} / ${t.mtu}`],
          ]}
        />
      </div>

      {t.peers.length > 0 && (
        <ul className="mt-2.5 space-y-1.5">
          {t.peers.map((p) => (
            <li key={p.publicKey} className="rounded-lg border border-rule/70 bg-fill/25 px-2.5 py-1.5 text-[11px]">
              <div className="flex flex-wrap justify-between gap-x-3 font-mono">
                <span className="text-ink" title={p.publicKey}>Peer {shortKey(p.publicKey)}</span>
                <span className="break-all text-ink-2">{p.liveEndpoint ?? p.endpoint ?? NO_DATA}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-x-3 text-muted">
                <span>Handshake {p.handshakeAge != null ? formatAgo(p.handshakeAge) : NO_DATA}</span>
                <span className="tabular">{formatBytes(p.rxBytes)} / {formatBytes(p.txBytes)}</span>
                <span className="break-all">{p.allowedIps.join(", ") || NO_DATA}</span>
              </div>
            </li>
          ))}
        </ul>
      )}
      {showConf && t.exportedConf && <ExportedConf tunnel={t} />}
    </div>
  );
}
