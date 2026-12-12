import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Power, QrCode, Shield, Trash2, Upload } from "lucide-react";
import { Checkbox, CopyButton, QueryErrorBanner } from "@/components/ui";
import { StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import {
  deleteWireGuard,
  getWireGuardStatus,
  mutateWireGuard,
  toggleWireGuard,
  type WireGuardTunnelView,
} from "@/lib/api";
import { formatAgo, formatBytes, NO_DATA } from "@/lib/format";
import { qrToSvgPath } from "@/lib/qr-svg";
import { useToastStore } from "@/stores/toast-store";

const DEFAULT_SLOTS = ["wg0", "wg1", "wg2", "wg3"];

function shortKey(key: string): string {
  if (!key) return NO_DATA;
  return key.length > 20 ? `${key.slice(0, 12)}…${key.slice(-6)}` : key;
}

export function WireGuardPanel() {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);

  const wgQ = useQuery({
    queryKey: ["vpn-wireguard"],
    queryFn: getWireGuardStatus,
    refetchInterval: 15_000,
  });

  const [busy, setBusy] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [expandedQrId, setExpandedQrId] = useState<string | null>(null);
  const [keygen, setKeygen] = useState<{ publicKey: string; privateKey: string } | null>(null);

  const [slotId, setSlotId] = useState("wg0");
  const [tunnelName, setTunnelName] = useState("");
  const [confText, setConfText] = useState("");
  const [enableOnImport, setEnableOnImport] = useState(false);
  const [masqueradeOnImport, setMasqueradeOnImport] = useState(true);

  const data = wgQ.data;
  const validIds = data?.validIds?.length ? data.validIds : DEFAULT_SLOTS;
  const tunnels: WireGuardTunnelView[] = data?.tunnels ?? [];

  async function onToggle(t: WireGuardTunnelView) {
    setBusy(`toggle-${t.id}`);
    try {
      await toggleWireGuard(t.id, !t.enabled);
      push(`${t.id} ${t.enabled ? "brought down" : "brought up"}`, "success");
      void qc.invalidateQueries({ queryKey: ["vpn-wireguard"] });
    } catch (e) {
      push(`Toggle ${t.id} failed`, "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onDelete(id: string) {
    setBusy(`del-${id}`);
    try {
      await deleteWireGuard(id);
      setConfirmDeleteId(null);
      push(`Deleted ${id}`, "success");
      void qc.invalidateQueries({ queryKey: ["vpn-wireguard"] });
    } catch (e) {
      push(`Delete ${id} failed`, "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onGenerateKeypair() {
    setBusy("keygen");
    try {
      const res = await mutateWireGuard({ action: "generate_keypair" });
      if (res.publicKey && res.privateKey) {
        setKeygen({ publicKey: res.publicKey, privateKey: res.privateKey });
        push("X25519 keypair generated", "success");
      }
    } catch (e) {
      push("Keygen failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onImportConf(ev: React.FormEvent) {
    ev.preventDefault();
    const trimmed = confText.trim();
    if (!trimmed) {
      push("Paste a wg-quick .conf before importing", "info");
      return;
    }
    setBusy("import");
    try {
      const res = await mutateWireGuard({
        action: "import_conf",
        id: slotId,
        name: tunnelName.trim() || undefined,
        conf: trimmed,
        enabled: enableOnImport,
        masquerade: masqueradeOnImport,
      });
      push(`Imported ${res.tunnel?.id ?? slotId}`, "success");
      setConfText("");
      setTunnelName("");
      void qc.invalidateQueries({ queryKey: ["vpn-wireguard"] });
    } catch (e) {
      push("WireGuard import failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <StudioCard
      title="Generic Dual-Stack WireGuard (wg0..wg3)"
      subtitle="Pure-Rust kernel tunnels via NETLINK_GENERIC · zero /usr/bin/wg · 0600 redacted secrets"
      badge={
        <StatusPill tone={data?.kernelAvailable ? "good" : "warn"} dot mono>
          {data?.kernelAvailable ? "NETLINK_GENERIC · Kernel WG" : "Kernel WG Offline"}
        </StatusPill>
      }
      action={
        <button
          type="button"
          disabled={busy === "keygen"}
          onClick={() => void onGenerateKeypair()}
          className="og-btn og-btn-sm"
        >
          <KeyRound className="h-3.5 w-3.5" aria-hidden />
          {busy === "keygen" ? "Generating…" : "Generate Keypair"}
        </button>
      }
    >
      <QueryErrorBanner
        title="WireGuard status unavailable"
        error={wgQ.error}
        onRetry={() => void wgQ.refetch()}
        className="mb-3"
      />

      {keygen && (
        <div className="mb-3 space-y-2 rounded-xl border border-accent/35 bg-accent-soft/40 p-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-ink">Generated X25519 Keypair (shown once)</span>
            <button type="button" onClick={() => setKeygen(null)} className="og-btn og-btn-ghost og-btn-sm">
              Dismiss
            </button>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="flex items-center justify-between gap-2 rounded-lg border border-rule bg-raised px-2.5 py-1.5">
              <div className="min-w-0">
                <div className="text-[10px] uppercase tracking-wider text-muted">Public Key</div>
                <div className="truncate font-mono text-[11px] text-ink">{keygen.publicKey}</div>
              </div>
              <CopyButton value={keygen.publicKey} label="Copy public key" />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-lg border border-rule bg-raised px-2.5 py-1.5">
              <div className="min-w-0">
                <div className="text-[10px] uppercase tracking-wider text-muted">Private Key</div>
                <div className="truncate font-mono text-[11px] text-ink">{keygen.privateKey}</div>
              </div>
              <CopyButton value={keygen.privateKey} label="Copy private key" />
            </div>
          </div>
        </div>
      )}

      {tunnels.length === 0 ? (
        <div className="mb-3 rounded-xl border border-rule bg-fill/50 p-3 text-xs text-muted">
          No WireGuard tunnels configured ({validIds.join(", ")} available). Import a{" "}
          <code className="font-mono text-ink">wg-quick .conf</code> below.
        </div>
      ) : (
        <div className="mb-4 space-y-2.5">
          {tunnels.map((t) => {
            const isFull = t.routingMode === "full_tunnel";
            const confirming = confirmDeleteId === t.id;
            const qrExpanded = expandedQrId === t.id;
            const qrSvg =
              qrExpanded && t.exportedConf
                ? (() => {
                    try {
                      return qrToSvgPath(t.exportedConf, "L", 4);
                    } catch {
                      return null;
                    }
                  })()
                : null;
            return (
              <div key={t.id} className="rounded-xl border border-rule bg-raised/60 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Shield className="h-3.5 w-3.5 text-accent" aria-hidden />
                    <span className="font-mono font-semibold text-ink">{t.id}</span>
                    {t.name && t.name !== t.id && <span className="font-medium text-ink-2">· {t.name}</span>}
                    <StatusPill tone={t.up ? "good" : t.enabled ? "warn" : "neutral"} dot mono>
                      {t.up ? "UP" : t.enabled ? "PENDING" : "DOWN"}
                    </StatusPill>
                    <StatusPill tone={isFull ? "warn" : "accent"} mono>
                      {isFull ? "full_tunnel" : "split"}
                    </StatusPill>
                    <StatusPill tone={t.masquerade === false ? "neutral" : "accent"} mono>
                      {t.masquerade === false ? "Routed" : "NAT"}
                    </StatusPill>
                  </div>

                  <div className="flex items-center gap-1.5">
                    {t.exportedConf && (
                      <button
                        type="button"
                        onClick={() => setExpandedQrId((cur) => (cur === t.id ? null : t.id))}
                        aria-expanded={qrExpanded}
                        className={`og-btn og-btn-sm ${qrExpanded ? "og-btn-primary" : ""}`}
                      >
                        <QrCode className="h-3.5 w-3.5" aria-hidden />
                        Client QR / Conf
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={busy != null}
                      onClick={() => void onToggle(t)}
                      className="og-btn og-btn-sm"
                    >
                      <Power className="h-3.5 w-3.5" aria-hidden />
                      {t.enabled ? "Disable" : "Enable"}
                    </button>
                    {confirming ? (
                      <>
                        <button
                          type="button"
                          disabled={busy != null}
                          onClick={() => void onDelete(t.id)}
                          className="og-btn og-btn-danger og-btn-sm"
                        >
                          Confirm Delete
                        </button>
                        <button
                          type="button"
                          disabled={busy != null}
                          onClick={() => setConfirmDeleteId(null)}
                          className="og-btn og-btn-sm"
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        disabled={busy != null}
                        onClick={() => setConfirmDeleteId(t.id)}
                        className="og-btn og-btn-ghost og-btn-sm"
                        aria-label={`Delete tunnel ${t.id}`}
                      >
                        <Trash2 className="h-3.5 w-3.5 text-bad-ink" aria-hidden />
                        Delete
                      </button>
                    )}
                  </div>
                </div>

                <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-3">
                  <div className="min-w-0 rounded-lg border border-rule bg-fill/40 px-2.5 py-1.5">
                    <div className="text-[10px] uppercase tracking-wider text-muted">Public Key</div>
                    <div className="mt-0.5 flex items-center justify-between gap-1">
                      <span className="truncate font-mono text-[11px] text-ink" title={t.publicKey}>
                        {shortKey(t.publicKey)}
                      </span>
                      <CopyButton value={t.publicKey} label={`Copy ${t.id} public key`} />
                    </div>
                  </div>
                  <div className="min-w-0 rounded-lg border border-rule bg-fill/40 px-2.5 py-1.5">
                    <div className="text-[10px] uppercase tracking-wider text-muted">Addresses · MTU {t.mtu}</div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-ink" title={t.addresses.join(", ")}>
                      {t.addresses.length ? t.addresses.join(", ") : NO_DATA}
                    </div>
                  </div>
                  <div className="rounded-lg border border-rule bg-fill/40 px-2.5 py-1.5">
                    <div className="text-[10px] uppercase tracking-wider text-muted">RX / TX</div>
                    <div className="tabular mt-0.5 font-mono text-[11px] text-ink">
                      {formatBytes(t.rxBytes)} / {formatBytes(t.txBytes)}
                    </div>
                  </div>
                </div>

                {t.peers.length > 0 && (
                  <div className="mt-2 space-y-1">
                    {t.peers.map((p) => (
                      <div
                        key={p.publicKey}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rule/70 bg-fill/25 px-2.5 py-1 font-mono text-[11px]"
                      >
                        <span className="truncate text-ink" title={p.publicKey}>
                          Peer {shortKey(p.publicKey)}
                        </span>
                        <span className="truncate text-muted">{p.liveEndpoint ?? p.endpoint ?? "No endpoint"}</span>
                        <span className="tabular text-ink-2">
                          HS {p.handshakeAge != null ? formatAgo(p.handshakeAge) : NO_DATA}
                        </span>
                        <span className="tabular text-muted">
                          {formatBytes(p.rxBytes)} / {formatBytes(p.txBytes)}
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {qrExpanded && t.exportedConf && (
                  <div className="mt-2.5 grid grid-cols-1 gap-3 rounded-xl border border-rule bg-fill/45 p-3 sm:grid-cols-[176px_minmax(0,1fr)]">
                    <div className="flex flex-col items-center justify-center">
                      {qrSvg ? (
                        <div className="w-40 rounded-lg border border-rule bg-white p-2 shadow-sm">
                          <svg
                            viewBox={qrSvg.viewBox}
                            role="img"
                            aria-label={`WireGuard client QR code for ${t.id}`}
                            shapeRendering="crispEdges"
                            className="block h-auto w-full"
                          >
                            <rect width="100%" height="100%" fill="#ffffff" />
                            <path d={qrSvg.path} fill="#000000" />
                          </svg>
                        </div>
                      ) : (
                        <div className="rounded-lg border border-rule bg-raised p-3 text-center text-[11px] text-muted">
                          Config exceeds QR v20 capacity; use Copy Conf.
                        </div>
                      )}
                    </div>
                    <div className="min-w-0 space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-ink">Exported wg-quick Config ({t.id})</span>
                        <CopyButton value={t.exportedConf} label="Copy Conf" />
                      </div>
                      <pre className="max-h-44 overflow-auto rounded-lg border border-rule bg-raised p-2 font-mono text-[10px] text-ink-2">
                        {t.exportedConf}
                      </pre>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      <form onSubmit={(e) => void onImportConf(e)} className="space-y-2.5 rounded-xl border border-rule bg-fill/35 p-3">
        <div className="text-xs font-semibold text-ink">Import wg-quick .conf</div>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <div>
            <label htmlFor="wg-slot-select" className="mb-1 block text-[11px] font-medium text-muted">
              Interface Slot
            </label>
            <select
              id="wg-slot-select"
              value={slotId}
              onChange={(e) => setSlotId(e.target.value)}
              className="og-input font-mono text-xs"
            >
              {validIds.map((id) => (
                <option key={id} value={id}>
                  {id}
                </option>
              ))}
            </select>
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="wg-name-input" className="mb-1 block text-[11px] font-medium text-muted">
              Tunnel Name (optional)
            </label>
            <input
              id="wg-name-input"
              type="text"
              value={tunnelName}
              onChange={(e) => setTunnelName(e.target.value)}
              placeholder="Site-to-Site / Roadwarrior"
              maxLength={64}
              className="og-input text-xs"
            />
          </div>
        </div>
        <div>
          <label htmlFor="wg-conf-textarea" className="mb-1 block text-[11px] font-medium text-muted">
            wg-quick Configuration
          </label>
          <textarea
            id="wg-conf-textarea"
            rows={5}
            value={confText}
            onChange={(e) => setConfText(e.target.value)}
            placeholder={"[Interface]\nPrivateKey = ...\nAddress = 10.66.0.2/32, fd42::2/128\n\n[Peer]\nPublicKey = ...\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.66.0.0/24"}
            className="og-input font-mono text-xs"
          />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-4">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-2">
              <Checkbox checked={enableOnImport} onChange={(e) => setEnableOnImport(e.target.checked)} />
              Bring tunnel up immediately after import
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-2">
              <Checkbox checked={masqueradeOnImport} onChange={(e) => setMasqueradeOnImport(e.target.checked)} />
              NAT Masquerade (LAN → wg*)
            </label>
          </div>
          <button type="submit" disabled={busy != null || !confText.trim()} className="og-btn og-btn-primary og-btn-sm">
            <Upload className="h-3.5 w-3.5" aria-hidden />
            {busy === "import" ? "Importing…" : "Import Tunnel"}
          </button>
        </div>
      </form>
    </StudioCard>
  );
}
