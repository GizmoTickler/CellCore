import { useState } from "react";
import { applyCellularMode, deleteCellularProfile } from "@/lib/api";
import type { MbnProfile, QuecProfileItem } from "@/types/cellcore";
import { PDP_OPTIONS, RAT_OPTIONS, isPaused, profileFields, saveProfileFields, type ProfileFields } from "./cellular-actions";
import { CheckField, ConfirmStrip, Disclosure, SelectField, TextField, withStored } from "./form";
import { useAction } from "./use-form";

const bands = (text: string) => text.split(/[\s,:]+/).filter(Boolean).join(":");
const bandError = (text: string) => (text.trim() && !/^\d{1,3}(:\d{1,3})*$/.test(bands(text)) ? "Band numbers, for example 41, 71" : undefined);

export function ApnProfileForm({ profile, mbnProfiles, onClose }: { profile: QuecProfileItem | null; mbnProfiles: MbnProfile[]; onClose: () => void }) {
  const { busy, run } = useAction("Profile change failed");
  // Taken once when the sheet opens: a refetch of the list must not touch what is being edited.
  const [f, setF] = useState<ProfileFields>(() => profileFields(profile));
  const [applyNow, setApplyNow] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const set = (p: Partial<ProfileFields>) => setF((cur) => ({ ...cur, ...p }));

  const paused = isPaused(profile);
  const errors = {
    iccid: f.iccid.trim() && !/^\d{10,20}$/.test(f.iccid.trim()) ? "10 to 20 digits, or empty for any SIM" : undefined,
    imei: f.imei.trim() && !/^\d{15}$/.test(f.imei.trim()) ? "15 digits, or empty" : undefined,
    ttl: /^(0|[1-9]\d{0,2})$/.test(f.ttl.trim() || "0") && Number(f.ttl) <= 255 ? undefined : "0 (off) or 1 to 255",
    lte: bandError(f.lteBands),
    sa: bandError(f.saNr5gBands),
    nsa: bandError(f.nsaNr5gBands),
  };
  const invalid = !f.apn.trim() || Object.values(errors).some(Boolean);

  const save = () => {
    const clean: ProfileFields = {
      ...f,
      name: f.name.trim() || f.apn.trim(),
      iccid: f.iccid.trim(),
      imei: f.imei.trim(),
      apn: f.apn.trim(),
      ttl: f.ttl.trim() || "0",
      lteBands: bands(f.lteBands),
      saNr5gBands: bands(f.saNr5gBands),
      nsaNr5gBands: bands(f.nsaNr5gBands),
      mobileProvider: f.mobileProvider.trim() || "Other",
      mbnProfile: f.mbnProfile.trim(),
    };
    void run(
      "save",
      async () => {
        const warnings = await saveProfileFields(clean, profile);
        if (applyNow) {
          try {
            const res = await applyCellularMode({ apn: clean.apn, pdpType: clean.pdpType });
            if (typeof res.note === "string") warnings.push(res.note);
          } catch (e) {
            throw new Error(`The profile was saved, but the modem did not take the APN: ${e instanceof Error ? e.message : String(e)}`);
          }
        }
        return warnings;
      },
      (warnings) => ({
        title: applyNow ? "Profile saved and APN applied" : "Profile saved",
        detail: warnings.join(" ") || (paused ? "It stays paused." : undefined),
        tone: warnings.length ? "info" : "success",
      }),
      ["cellular-profiles", "dataplane-profiles", "cellular-mode"],
      onClose
    );
  };

  const mbnOptions = withStored([["", "No carrier profile"], ...mbnProfiles.map((m) => [m.name, m.name] as const)], f.mbnProfile);

  return (
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); if (!invalid && busy == null) save(); }}>
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <TextField label="Profile name" value={f.name} onChange={(name) => set({ name })} placeholder="Main carrier" mono={false} />
        <TextField label="APN" value={f.apn} onChange={(apn) => set({ apn })} placeholder="internet" />
        <SelectField label="IP type" value={f.pdpType} onChange={(pdpType) => set({ pdpType })} options={PDP_OPTIONS} hint="Stored in the modem. A session CellCore runs itself uses the IP family under Data connection." />
        <TextField label="SIM ICCID" value={f.iccid} onChange={(iccid) => set({ iccid })} error={errors.iccid} hint="Empty matches any SIM" numeric />
      </div>

      <Disclosure title="Network, bands and identity" note="Optional">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <SelectField label="Network type" value={f.networkType} onChange={(networkType) => set({ networkType })} options={withStored(RAT_OPTIONS, f.networkType)} />
          <TextField label="Packet TTL" value={f.ttl} onChange={(ttl) => set({ ttl })} error={errors.ttl} hint="0 leaves it alone" numeric />
          <TextField label="LTE bands" value={f.lteBands} onChange={(lteBands) => set({ lteBands })} error={errors.lte} placeholder="2, 4, 12, 66" hint="Empty keeps the current bands" />
          <TextField label="5G standalone bands" value={f.saNr5gBands} onChange={(saNr5gBands) => set({ saNr5gBands })} error={errors.sa} placeholder="41, 71" />
          <TextField label="5G non-standalone bands" value={f.nsaNr5gBands} onChange={(nsaNr5gBands) => set({ nsaNr5gBands })} error={errors.nsa} placeholder="41, 77" />
          <TextField label="Mobile provider" value={f.mobileProvider} onChange={(mobileProvider) => set({ mobileProvider })} mono={false} hint="Up to 32 characters" />
          <TextField label="IMEI" value={f.imei} onChange={(imei) => set({ imei })} error={errors.imei} hint="Stored with the profile" numeric />
          <SelectField label="Carrier profile (MBN)" value={f.mbnProfile} onChange={(mbnProfile) => set({ mbnProfile })} options={mbnOptions} hint="Selected again whenever this SIM is found, also after a choice by hand" />
        </div>
      </Disclosure>

      <CheckField
        label="Use this APN on the modem now"
        hint="Reconnects the data session for a few seconds, with no automatic revert. Without it, the gateway applies the profile that matches the SIM on its next check."
        checked={applyNow}
        onChange={setApplyNow}
      />
      {paused && <p className="text-xs text-muted">This profile is paused and stays paused after saving.</p>}

      {confirmDelete && profile?.index != null && (
        <ConfirmStrip
          text={`Delete the profile ${profile.name}?`}
          confirmLabel="Delete profile"
          busy={busy === "delete"}
          onCancel={() => setConfirmDelete(false)}
          onConfirm={() => void run("delete", () => deleteCellularProfile(profile.index!), () => { onClose(); return { title: "Profile deleted" }; }, ["cellular-profiles", "dataplane-profiles"])}
        />
      )}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        {profile?.index != null && !confirmDelete ? (
          <button type="button" disabled={busy != null} onClick={() => setConfirmDelete(true)} className="og-btn og-btn-danger og-btn-sm">Delete profile</button>
        ) : (
          <span />
        )}
        <button type="submit" disabled={busy != null || invalid} className="og-btn og-btn-primary og-btn-sm">
          {busy === "save" ? "Saving…" : applyNow ? "Save and apply" : "Save profile"}
        </button>
      </div>
    </form>
  );
}
