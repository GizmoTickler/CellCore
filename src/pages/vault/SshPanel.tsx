import { useState } from "react";
import { Trash2 } from "lucide-react";
import { addAdminSshKey, deleteAdminSshKey, saveAdminDropbear, type AdminAccessInstance, type AdminAccessResponse } from "@/lib/api";
import { Callout, CopyButton, EmptyState } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { Check, ConfirmButton, INLINE, Info, NumField, SelectField, ServerConfirm, TextField, inRange, useAction, useDraft } from "./form";

export function SshPanel({ access }: { access: AdminAccessResponse }) {
  const action = useAction();
  const { act, busy } = action;
  const [key, setKey] = useState("");
  const { service, server } = access;

  return (
    <div className="space-y-4 text-xs">
      <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-ink">SSH service</span>
          <StatusPill tone={service.running ? "good" : "bad"} dot>{service.running ? "Running" : "Stopped"}</StatusPill>
        </div>
        <Info
          rows={[
            ["Answered by", !service.running ? null : server.serving ? "CellCore" : "dropbear"],
            ["Process", service.pid],
            ["Keys that open a shell", access.shellKeys],
            ...(server.serving ? ([["Open connections", server.connections], ["Logins since start", server.logins], ["Connections without a login", server.refused]] as const) : []),
          ]}
        />
        {access.instances.some((i) => i.enabled === false) && (
          <Callout tone="warn" title="SSH is switched off in the stored settings">Saving any SSH setting below switches it on.</Callout>
        )}
        {server.dropbearKeptBecause.length > 0 && (
          <Callout tone="warn" title="dropbear answers SSH for now">
            {server.dropbearKeptBecause.map((w) => <div key={w} className="break-words">{w}</div>)}
          </Callout>
        )}
        <Info cols={1} rows={[["Ports in use on this gateway", access.listening.join(", ")]]} />
      </div>

      {access.instances.map((inst) => <SshSettings key={inst.id} inst={inst} access={access} />)}

      <form
        className="space-y-3 rounded-xl border border-rule p-3"
        onSubmit={(e) => {
          e.preventDefault();
          void act("add", () => addAdminSshKey({ key: key.trim() }), { ok: "Key added", fail: "Key was not added", keys: [["ow-acc"], ["security-audit"]], done: () => setKey("") });
        }}
      >
        <TextField label="Add a public key" value={key} onChange={setKey} placeholder="ssh-ed25519 AAAA… name@computer" autoComplete="off" spellCheck={false} />
        <div className="flex justify-end">
          <button type="submit" disabled={busy != null || !key.trim()} className="og-btn og-btn-primary og-btn-sm">{busy === "add" ? "Adding…" : "Add key"}</button>
        </div>
      </form>

      {access.keyErrors.length > 0 && (
        <Callout tone="warn" title="Some lines in the key file are not valid keys">
          {access.keyErrors.map((e) => <div key={e.line}>Line {e.line}: {e.error}</div>)}
        </Callout>
      )}
      <div className="space-y-2">
        {access.keys.length === 0 && <EmptyState title="No authorized keys" hint="Add one before you turn password sign-in off." />}
        {access.keys.map((k) => (
          <div key={k.fingerprint} className="space-y-1.5 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="min-w-0 break-all font-semibold text-ink">{k.comment || "Unnamed key"}</span>
              <span className="flex items-center gap-1">
                <CopyButton value={k.fingerprint} label="Fingerprint" />
                <ConfirmButton
                  ariaLabel={`Remove key ${k.comment || k.fingerprint}`}
                  confirmLabel="Remove key"
                  disabled={busy != null}
                  onConfirm={() =>
                    void act(`del-${k.fingerprint}`, (confirm) => deleteAdminSshKey({ fingerprint: k.fingerprint, ...(confirm ? { confirm } : {}) }, INLINE), {
                      ok: "Key removed",
                      fail: "Key was not removed",
                      keys: [["ow-acc"], ["security-audit"]],
                    })
                  }
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden />
                </ConfirmButton>
              </span>
            </div>
            <div className="break-all font-mono text-[11px] text-muted">{k.keyType} {k.bits} {k.fingerprint}</div>
            {k.forcedCommand && <div className="text-ink-2">Only runs <code className="break-all font-mono text-ink">{k.forcedCommand}</code></div>}
            {k.options && !k.forcedCommand && <div className="text-ink-2">Options: <code className="break-all font-mono text-ink">{k.options}</code></div>}
            <ServerConfirm action={action} forKey={`del-${k.fingerprint}`} confirmLabel="Remove key" />
          </div>
        ))}
      </div>
    </div>
  );
}

function SshSettings({ inst, access }: { inst: AdminAccessInstance; access: AdminAccessResponse }) {
  const action = useAction();
  const { act, busy } = action;
  const d = useDraft({ port: String(inst.port), interface: inst.interface ?? "", passwordAuth: inst.passwordAuth, rootPasswordAuth: inst.rootPasswordAuth, useDropbear: Boolean(inst.useDropbear) });
  const v = d.v;
  const names = [...new Set(["lan", inst.interface, ...access.interfaces].filter(Boolean))];
  const passwords = v.passwordAuth && v.rootPasswordAuth;
  const lockout = !passwords && access.shellKeys === 0;
  const set = <K extends keyof typeof v>(k: K, x: (typeof v)[K]) => { d.set(k, x); action.cancelAsk(); };

  const save = () => {
    const sent = d.edits;
    void act(
      "ssh",
      (confirm) =>
        saveAdminDropbear({ id: inst.id, port: v.port.trim(), interface: v.interface, passwordAuth: v.passwordAuth, rootPasswordAuth: v.rootPasswordAuth, useDropbear: v.useDropbear, ...(confirm ? { confirm } : {}) }, INLINE),
      { ok: "SSH settings saved", fail: "SSH settings were not saved", keys: [["ow-acc"], ["security-audit"]], done: () => d.settle(sent) }
    );
  };

  return (
    <div className="space-y-3 rounded-xl border border-rule p-3">
      <div className="font-semibold text-ink">SSH access</div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <NumField label="Port" min={1} max={65535} value={v.port} onChange={(x) => set("port", x)} />
        <SelectField
          label="Listen on"
          value={v.interface}
          onChange={(x) => set("interface", x)}
          options={[["", "All interfaces (recommended)"], ...names.map((n) => [n, n === "lan" ? "lan (local network)" : n] as const)]}
          hint="The firewall blocks SSH on the cellular side either way."
        />
      </div>
      <Check label="Allow password sign-in" checked={v.passwordAuth} onChange={(x) => set("passwordAuth", x)} />
      <Check label="Allow root to sign in with a password" hint="Root is the only account, so passwords work only with both on." checked={v.rootPasswordAuth} onChange={(x) => set("rootPasswordAuth", x)} />
      <Check label="Use dropbear instead of CellCore's own SSH server" hint="dropbear also takes over by itself when password sign-in is on or CellCore stops answering." checked={v.useDropbear} onChange={(x) => set("useDropbear", x)} />
      {lockout && <Callout tone="bad" title="Add a key that can open a shell first">Without one, turning passwords off would lock you out of SSH. The gateway refuses it.</Callout>}
      <p className="text-[11px] text-muted">If SSH does not answer after the change, the gateway restores the previous settings.</p>
      <div className="flex justify-end gap-2">
        {d.dirty && <button type="button" onClick={() => { d.reset(); action.cancelAsk(); }} className="og-btn og-btn-sm">Discard changes</button>}
        <button type="button" disabled={busy != null || !d.dirty || lockout || !inRange(v.port, 1, 65535)} onClick={save} className="og-btn og-btn-primary og-btn-sm">
          {busy === "ssh" ? "Saving…" : "Save SSH access"}
        </button>
      </div>
      <ServerConfirm action={action} forKey="ssh" confirmLabel="Apply" />
    </div>
  );
}
