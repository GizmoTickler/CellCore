import { useId, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { KeyRound, Plus } from "lucide-react";
import { getWireGuardStatus, mutateWireGuard, type WireGuardTunnelView } from "@/lib/api";
import { Callout, CopyButton, InspectorSheet } from "@/components/ui";
import { useToastStore } from "@/stores/toast-store";
import { CheckField, Disclosure, Section, SelectField, TextField } from "./parts";
import { ADVANCED_FIELDS, configFingerprint, draftOf, listOf, MAX_PEERS, newPeer, requestOf, validateDraft, type PeerDraft, type TunnelDraft } from "./wireguard-form";
import { WireGuardPeerFields } from "./WireGuardPeerFields";

/**
 * Create or edit one tunnel. The form is seeded once from `tunnel` and never from later refetches.
 * Mount it with a `key` per tunnel.
 */
export function WireGuardEditorSheet({
  tunnel, freeIds, onClose,
}: {
  /** null creates a tunnel in one of `freeIds`. */
  tunnel: WireGuardTunnelView | null;
  freeIds: string[];
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const formId = useId();
  const isNew = tunnel === null;
  const [opened] = useState(() => ({ tunnel, freeIds, draft: draftOf(tunnel, freeIds[0] ?? "") }));
  const [draft, setDraft] = useState<TunnelDraft>(opened.draft);
  const [checked, setChecked] = useState(false);
  const [busy, setBusy] = useState<"save" | "keygen" | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [newPublicKey, setNewPublicKey] = useState<string | null>(null);
  const [discarding, setDiscarding] = useState(false);

  const errors = checked ? validateDraft(draft, isNew) : {};
  const errorCount = Object.keys(errors).length;
  const dirty = JSON.stringify(draft) !== JSON.stringify(opened.draft);
  const patch = (p: Partial<TunnelDraft>) => setDraft((d) => ({ ...d, ...p }));
  const patchPeer = (uid: number, p: Partial<PeerDraft>) =>
    setDraft((d) => ({ ...d, peers: d.peers.map((x) => (x.uid === uid ? { ...x, ...p } : x)) }));

  const hasDefault = draft.peers.some((p) => listOf(p.allowedIps).some((v) => v === "0.0.0.0/0" || v === "::/0"));
  const routeNote =
    draft.routingMode === "full_tunnel" && !hasDefault
      ? "No peer allows 0.0.0.0/0 or ::/0, so the default route will not use this tunnel."
      : draft.routingMode === "split" && hasDefault
        ? "Split mode skips the default route. Choose full tunnel to send all traffic."
        : null;

  function requestClose() {
    if (busy === "save") return;
    if (dirty && !discarding) setDiscarding(true);
    else onClose();
  }

  async function generateKey() {
    setBusy("keygen");
    setFailure(null);
    try {
      const res = await mutateWireGuard({ action: "generate_keypair" });
      if (!res.privateKey || !res.publicKey) throw new Error("The gateway returned no key pair.");
      patch({ privateKey: res.privateKey });
      setNewPublicKey(res.publicKey);
    } catch (e) {
      setFailure(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function save(ev: React.FormEvent) {
    ev.preventDefault();
    setChecked(true);
    setFailure(null);
    if (Object.keys(validateDraft(draft, isNew)).length) return;
    setBusy("save");
    try {
      // Saving replaces the whole peer list, so never save over a tunnel that changed meanwhile.
      const current = (await getWireGuardStatus()).tunnels.find((t) => t.id === draft.id);
      if (isNew && current) throw new Error(`${draft.id} was created in the meantime. Choose another interface.`);
      if (opened.tunnel && (!current || configFingerprint(current) !== configFingerprint(opened.tunnel))) {
        throw new Error(`${draft.id} was changed or deleted since this form was opened. Close it and open it again.`);
      }
      await mutateWireGuard(requestOf(draft, isNew));
      push(isNew ? `${draft.id} created` : `${draft.id} saved`, "success");
      void qc.invalidateQueries({ queryKey: ["vpn-wireguard"] });
      onClose();
    } catch (e) {
      setFailure(e instanceof Error ? e.message : String(e));
      void qc.invalidateQueries({ queryKey: ["vpn-wireguard"] });
    } finally {
      setBusy(null);
    }
  }

  const footer = discarding ? (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <span className="mr-auto text-xs text-ink" role="status">
        Discard your changes?
      </span>
      <button type="button" onClick={() => setDiscarding(false)} className="og-btn og-btn-sm">
        Keep editing
      </button>
      <button type="button" onClick={onClose} className="og-btn og-btn-danger og-btn-sm">
        Discard
      </button>
    </div>
  ) : (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <span className="mr-auto text-xs text-bad-ink" role="status">
        {errorCount > 0 && `${errorCount} ${errorCount === 1 ? "field needs" : "fields need"} attention`}
      </span>
      <button type="button" disabled={busy === "save"} onClick={requestClose} className="og-btn og-btn-sm">
        Cancel
      </button>
      <button type="submit" form={formId} disabled={busy != null} className="og-btn og-btn-primary og-btn-sm">
        {busy === "save" ? "Saving…" : isNew ? "Create tunnel" : "Save tunnel"}
      </button>
    </div>
  );

  const keyInput = (
    <div className="space-y-2">
      <TextField
        label={isNew ? "Private key (optional)" : "New private key"}
        type="password"
        value={draft.privateKey}
        onChange={(v) => {
          patch({ privateKey: v });
          setNewPublicKey(null);
        }}
        error={errors.privateKey}
        hint={isNew ? "Leave empty and the gateway generates one." : undefined}
      />
      <button type="button" disabled={busy != null} onClick={() => void generateKey()} className="og-btn og-btn-sm">
        <KeyRound className="h-3.5 w-3.5" aria-hidden />
        {busy === "keygen" ? "Generating…" : "Generate a key"}
      </button>
      {newPublicKey && (
        <div className="flex items-center justify-between gap-2 text-xs">
          <span className="min-w-0 break-all font-mono text-ink-2">Public key: {newPublicKey}</span>
          <CopyButton value={newPublicKey} label="public key" />
        </div>
      )}
    </div>
  );

  return (
    <InspectorSheet
      open
      onClose={requestClose}
      title={isNew ? "New WireGuard tunnel" : `Edit ${tunnel.id}`}
      subtitle={!isNew && tunnel.enabled ? "Saving reapplies the tunnel. Connections through it may pause briefly." : undefined}
      widthClass="md:w-[520px] lg:w-[580px]"
      footer={footer}
    >
      <form id={formId} noValidate onSubmit={(e) => void save(e)} className="space-y-4">
        {failure && (
          <Callout tone="bad" title="Not saved">
            {failure}
          </Callout>
        )}
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          {isNew && (
            <SelectField label="Interface" value={draft.id} onChange={(v) => patch({ id: v })} options={opened.freeIds.map((id) => [id, id] as const)} />
          )}
          <TextField label="Name" value={draft.name} onChange={(v) => patch({ name: v })} maxLength={64} placeholder="Office" />
        </div>
        <TextField
          label="Interface addresses"
          multiline
          value={draft.addresses}
          onChange={(v) => patch({ addresses: v })}
          error={errors.addresses}
          placeholder="10.66.0.2/32, fd42::2/128"
          hint="IPv4 and IPv6 with a prefix, separated by commas."
        />
        <SelectField
          label="Routing"
          value={draft.routingMode}
          onChange={(v) => patch({ routingMode: v })}
          options={[["split", "Split: only the allowed networks"], ["full_tunnel", "Full tunnel: all traffic"]]}
          hint={routeNote}
        />
        <CheckField label="Translate LAN addresses (NAT)" hint="Needed unless the other side has a route back to your LAN. IPv4 only: LAN devices keep their own IPv6 addresses in the tunnel." checked={draft.masquerade} onChange={(v) => patch({ masquerade: v })} />
        {isNew && <CheckField label="Turn the tunnel on after creating it" checked={draft.enabled} onChange={(v) => patch({ enabled: v })} />}

        <Section title="Private key">
          {isNew ? (
            keyInput
          ) : (
            <>
              <p className="text-xs text-ink-2">
                {tunnel.hasPrivateKey ? "A key is stored on the gateway and kept when you save." : "No key is stored. The gateway generates one when you save."}
              </p>
              <CheckField
                label="Replace the private key"
                hint="The current key cannot be recovered, and every peer must be given the new public key."
                checked={draft.replaceKey}
                onChange={(v) => {
                  patch({ replaceKey: v, privateKey: "" });
                  setNewPublicKey(null);
                }}
              />
              {draft.replaceKey && keyInput}
            </>
          )}
        </Section>

        <Disclosure title="Advanced options" forceOpen={ADVANCED_FIELDS.some((f) => errors[f])}>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <TextField label="MTU" inputMode="numeric" value={draft.mtu} onChange={(v) => patch({ mtu: v })} error={errors.mtu} hint="1280 to 9000" />
            <TextField label="Listen port" inputMode="numeric" value={draft.listenPort} onChange={(v) => patch({ listenPort: v })} error={errors.listenPort} hint="0 picks a free port" />
            <TextField label="Firewall mark" value={draft.fwmark} onChange={(v) => patch({ fwmark: v })} error={errors.fwmark} hint="0 is automatic" />
          </div>
        </Disclosure>

        <div className="space-y-2.5">
          <h3 className="text-xs font-semibold text-ink">Peers ({draft.peers.length})</h3>
          {draft.peers.map((p, i) => (
            <WireGuardPeerFields
              key={p.uid}
              peer={p}
              index={i}
              errors={errors}
              onChange={(change) => patchPeer(p.uid, change)}
              onRemove={() => patch({ peers: draft.peers.filter((x) => x.uid !== p.uid) })}
            />
          ))}
          <button type="button" disabled={draft.peers.length >= MAX_PEERS} onClick={() => patch({ peers: [...draft.peers, newPeer()] })} className="og-btn og-btn-sm">
            <Plus className="h-3.5 w-3.5" aria-hidden />
            Add peer
          </button>
        </div>
      </form>
    </InspectorSheet>
  );
}
