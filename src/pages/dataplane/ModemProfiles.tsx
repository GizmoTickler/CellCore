import { useState, type FormEvent } from "react";
import { Plus, Trash2 } from "lucide-react";
import { deleteModemProfile, saveModemProfile, type ModemProfileReq } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { ScrollTableWrap, StatusPill } from "@/components/shell/OrbitalPrimitives";
import type { WdsProfileSummary } from "@/types/cellcore";
import { CARRIER_OWN } from "./cellular-actions";
import { ConfirmStrip, Disclosure, SelectField, TextField, type Options } from "./form";
import { useAction } from "./use-form";

const REFRESH = ["dataplane-profiles", "dataplane-status", "dataplane-slices"];
const TYPES: Options = [["IPV4V6", "IPv4 and IPv6"], ["IPV4", "IPv4 only"], ["IPV6", "IPv6 only"]];
const AUTH: Options = [["NONE", "None"], ["PAP", "PAP"], ["CHAP", "CHAP"], ["PAP_OR_CHAP", "PAP or CHAP"]];
const AUTH_TEXT = new Map(AUTH);

type Draft = Omit<ModemProfileReq, "password"> & { password: string };
const NEW: Draft = { name: "", apn: "", pdpType: "IPV4V6", auth: "NONE", username: "", password: "" };

const draftOf = (p: WdsProfileSummary): Draft => ({
  index: p.index,
  name: p.name,
  apn: p.apn,
  pdpType: TYPES.some(([v]) => v === p.pdpType) ? (p.pdpType ?? "IPV4V6") : "IPV4V6",
  auth: AUTH_TEXT.has(p.auth ?? "") ? (p.auth ?? "NONE") : "NONE",
  username: p.username,
  password: "",
});

/** The profiles stored in the modem: the main connection and every VLAN slice start from one. */
export function ModemProfiles({ profiles, active, error, onRetry }: { profiles: WdsProfileSummary[]; active: number | null; error: unknown; onRetry: () => void }) {
  const { busy, run } = useAction("Profile change failed");
  const [edit, setEdit] = useState<{ draft: Draft; stored?: WdsProfileSummary } | null>(null);
  const [armed, setArmed] = useState<WdsProfileSummary | null>(null);
  const working = busy != null;

  const save = (d: Draft) => {
    const { password, ...rest } = d;
    void run(
      "save",
      () => saveModemProfile({ ...rest, ...(password ? { password } : {}) }),
      (r) => ({ title: `Profile ${r.profile?.index ?? ""} saved`, detail: r.note ?? undefined }),
      REFRESH,
      () => setEdit(null)
    );
  };

  return (
    <Disclosure title="Data profiles in the modem" note={`${profiles.length}`}>
      <QueryErrorBanner title="Modem data profiles unavailable" error={error} onRetry={onRetry} />
      {profiles.length === 0 ? (
        <p className="text-xs text-muted">None reported yet.</p>
      ) : (
        <ScrollTableWrap label="Modem data profiles">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-rule bg-fill/60 text-muted">
              <tr>
                {["Number", "APN", "Name", "Type", "Sign-in", "CID"].map((h) => <th key={h} scope="col" className="whitespace-nowrap px-2.5 py-1.5 font-medium">{h}</th>)}
                <th scope="col" aria-label="Actions" className="px-2.5 py-1.5" />
              </tr>
            </thead>
            <tbody className="divide-y divide-rule font-mono text-ink">
              {profiles.map((p) => (
                <tr key={p.index}>
                  <td className="whitespace-nowrap px-2.5 py-1.5">{p.index}{p.index === active && <> <StatusPill tone="good">Chosen</StatusPill></>}</td>
                  <td className="px-2.5 py-1.5">{p.apn || NO_DATA}</td>
                  <td className="px-2.5 py-1.5">{p.name || NO_DATA}</td>
                  <td className="px-2.5 py-1.5">{p.pdpType ?? NO_DATA}</td>
                  <td className="px-2.5 py-1.5">{AUTH_TEXT.get(p.auth ?? "") ?? p.auth ?? NO_DATA}{p.username ? ` (${p.username}${p.hasPassword ? ", password set" : ""})` : ""}</td>
                  <td className="px-2.5 py-1.5">{p.cid ?? NO_DATA}</td>
                  <td className="whitespace-nowrap px-2.5 py-1 text-right font-sans">
                    <button type="button" disabled={working} aria-label={`Edit profile ${p.index}`} onClick={() => { setArmed(null); setEdit({ draft: draftOf(p), stored: p }); }} className="og-btn og-btn-ghost og-btn-sm">Edit</button>
                    <button type="button" disabled={working || p.index === 1 || p.index === active} aria-label={`Delete profile ${p.index}`} onClick={() => { setEdit(null); setArmed(p); }} className="og-btn og-btn-ghost og-btn-sm text-bad-ink"><Trash2 className="h-3.5 w-3.5" aria-hidden /></button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollTableWrap>
      )}
      {armed && (
        <ConfirmStrip
          text={`Delete profile ${armed.index} (${armed.apn || "no APN"})?${CARRIER_OWN.test(armed.apn) ? " The carrier's firmware uses it for calls, text messages or emergencies." : ""}`}
          confirmLabel="Delete profile"
          busy={busy === "delete"}
          onCancel={() => setArmed(null)}
          onConfirm={() => void run("delete", () => deleteModemProfile(armed.index), `Profile ${armed.index} deleted`, REFRESH, () => setArmed(null))}
        />
      )}
      {edit && <ProfileForm key={edit.draft.index ?? "new"} initial={edit.draft} stored={edit.stored} active={edit.draft.index != null && edit.draft.index === active} busy={working} onSave={save} onCancel={() => setEdit(null)} />}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="min-w-0 flex-1 basis-60 text-[11px] text-muted">Choose which one the gateway uses under LAN and passthrough, Data connection. Each VLAN slice has its own.</p>
        {!edit && <button type="button" disabled={working} onClick={() => { setArmed(null); setEdit({ draft: NEW }); }} className="og-btn og-btn-sm"><Plus className="h-3.5 w-3.5" aria-hidden />Add profile</button>}
      </div>
    </Disclosure>
  );
}

function ProfileForm({ initial, stored, active, busy, onSave, onCancel }: { initial: Draft; stored?: WdsProfileSummary; active: boolean; busy: boolean; onSave: (d: Draft) => void; onCancel: () => void }) {
  const [d, setD] = useState(initial);
  const set = (p: Partial<Draft>) => setD((cur) => ({ ...cur, ...p }));
  const signIn = d.auth !== "NONE";
  const userError = signIn && !d.username.trim() ? "Needed for a sign-in" : undefined;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!busy && d.apn.trim() && !userError) onSave(d);
  };
  return (
    <form onSubmit={submit} className="space-y-2.5 rounded-xl border border-accent/40 bg-fill/40 p-3 text-xs">
      <div className="font-semibold text-ink">{stored ? `Edit profile ${stored.index}` : "Add profile"}</div>
      {CARRIER_OWN.test(stored?.apn ?? "") && <p className="text-warn-ink">The carrier's firmware uses this profile for calls, text messages or emergencies.</p>}
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
        <TextField label="APN" value={d.apn} onChange={(apn) => set({ apn })} placeholder="internet" />
        <TextField label="Name" value={d.name} onChange={(name) => set({ name })} mono={false} hint="Optional" />
        <SelectField label="IP type" value={d.pdpType} onChange={(pdpType) => set({ pdpType })} options={TYPES} />
        <SelectField label="Sign-in" value={d.auth} onChange={(auth) => set({ auth })} options={AUTH} />
        {signIn && (
          <>
            <TextField label="User name" value={d.username} onChange={(username) => set({ username })} error={userError} />
            <TextField label="Password" type="password" value={d.password} onChange={(password) => set({ password })} hint={stored?.hasPassword ? "Leave empty to keep the stored one" : undefined} />
          </>
        )}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-muted">{active ? "The connection starts again with the new values." : ""}</span>
        <div className="flex gap-1.5">
          <button type="button" onClick={onCancel} className="og-btn og-btn-ghost og-btn-sm">Cancel</button>
          <button type="submit" disabled={busy || !d.apn.trim() || Boolean(userError)} className="og-btn og-btn-primary og-btn-sm">{busy ? "Saving…" : "Save profile"}</button>
        </div>
      </div>
    </form>
  );
}
