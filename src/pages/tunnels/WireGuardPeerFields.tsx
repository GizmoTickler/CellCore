import { Trash2 } from "lucide-react";
import { SelectField, TextField } from "./parts";
import type { DraftErrors, PeerDraft, PskMode } from "./wireguard-form";

export function WireGuardPeerFields({
  peer, index, errors, onChange, onRemove,
}: {
  peer: PeerDraft;
  index: number;
  errors: DraftErrors;
  onChange: (patch: Partial<PeerDraft>) => void;
  onRemove: () => void;
}) {
  const err = (field: string) => errors[`${peer.uid}.${field}`];
  const pskOptions: ReadonlyArray<readonly [PskMode, string]> = peer.storedPsk
    ? [["keep", "Keep the stored key"], ["set", "Replace the key"], ["none", "Remove the key"]]
    : [["none", "Not used"], ["set", "Set a key"]];
  return (
    <fieldset className="min-w-0 space-y-2.5 rounded-xl border border-rule bg-raised/60 p-3">
      <legend className="sr-only">Peer {index + 1}</legend>
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-ink" aria-hidden>
          Peer {index + 1}
        </span>
        <button type="button" onClick={onRemove} aria-label={`Remove peer ${index + 1}`} className="og-btn og-btn-ghost og-btn-sm">
          <Trash2 className="h-3.5 w-3.5 text-bad-ink" aria-hidden />
          Remove
        </button>
      </div>
      <TextField label="Public key" value={peer.publicKey} onChange={(v) => onChange({ publicKey: v })} error={err("publicKey")} />
      <TextField
        label="Allowed IPs"
        multiline
        value={peer.allowedIps}
        onChange={(v) => onChange({ allowedIps: v })}
        error={err("allowedIps")}
        placeholder="10.66.0.0/24, fd42::/64"
        hint="Networks reached through this peer, separated by commas."
      />
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <TextField label="Endpoint" value={peer.endpoint} onChange={(v) => onChange({ endpoint: v })} error={err("endpoint")} placeholder="vpn.example.com:51820" hint="Empty if this peer connects to the gateway. That needs a fixed listen port and a firewall rule that lets the port in from the internet." />
        <TextField label="Keepalive (seconds)" inputMode="numeric" value={peer.keepalive} onChange={(v) => onChange({ keepalive: v })} error={err("keepalive")} hint="0 turns it off." />
      </div>
      <SelectField label="Preshared key" value={peer.pskMode} onChange={(v) => onChange({ pskMode: v as PskMode, psk: "" })} error={err("pskMode")} options={pskOptions} />
      {peer.pskMode === "set" && (
        <TextField label="New preshared key" type="password" value={peer.psk} onChange={(v) => onChange({ psk: v })} error={err("psk")} />
      )}
    </fieldset>
  );
}
