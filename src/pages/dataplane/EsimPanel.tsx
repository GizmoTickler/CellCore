import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Download, Info, Pencil, Power, RefreshCw, Trash2, X } from "lucide-react";
import {
  deleteEsimProfile, disableEsimProfile, downloadEsimProfile, enableEsimProfile,
  getEsimStatus, setEsimNickname, type EsimProfile,
} from "@/lib/api/esim";
import { QueryErrorBanner } from "@/components/ui";
import { MetricTile, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { NO_DATA } from "@/lib/format";
import { useToastStore } from "@/stores/toast-store";

export function EsimPanel() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [slot, setSlot] = useState<1 | 2>(1);
  const [busy, setBusy] = useState<string | null>(null);
  const [activationCode, setActivationCode] = useState("");
  const [confirmationCode, setConfirmationCode] = useState("");
  const [editingIccid, setEditingIccid] = useState<string | null>(null);
  const [nickDraft, setNickDraft] = useState("");
  const [armedDelete, setArmedDelete] = useState<string | null>(null);

  const esimQ = useQuery({ queryKey: ["esim-status", slot], queryFn: () => getEsimStatus(slot), retry: false });
  const data = esimQ.data;
  const euiccPresent = Boolean(data?.euiccPresent);
  const profiles = data?.profiles ?? [];

  const run = async (key: string, fn: () => Promise<unknown>, okMsg: string, onDone?: () => void) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      onDone?.();
      void qc.invalidateQueries({ queryKey: ["esim-status", slot] });
    } catch (e) {
      push("eSIM operation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleInstall = (ev: FormEvent) => {
    ev.preventDefault();
    const code = activationCode.trim();
    if (!code || !euiccPresent || busy != null) return;
    const conf = confirmationCode.trim();
    void run(
      "download",
      () => downloadEsimProfile({ activationCode: code, ...(conf ? { confirmationCode: conf } : {}), slot }),
      "eSIM profile downloaded",
      () => { setActivationCode(""); setConfirmationCode(""); }
    );
  };

  const toggleProfile = (p: EsimProfile) => {
    const enabled = p.profileState === "enabled";
    setArmedDelete(null);
    void run(
      `toggle-${p.iccid}`,
      () => (enabled ? disableEsimProfile({ iccid: p.iccid, slot, refresh: true }) : enableEsimProfile({ iccid: p.iccid, slot, refresh: true })),
      enabled ? "eSIM profile disabled" : "eSIM profile enabled"
    );
  };

  return (
    <div className="space-y-4">
      <QueryErrorBanner title="eSIM status unavailable" error={esimQ.error} onRetry={() => void esimQ.refetch()} />

      <StudioCard
        title="eSIM / eUICC Manager (SGP.22 LPAd)"
        subtitle="Native AF_QIPCRTR QMI_UIM APDU & SM-DP+ profile provisioning"
        badge={
          <StatusPill tone={euiccPresent ? "good" : "neutral"} dot mono>
            {esimQ.isPending ? "probing" : euiccPresent ? "eUICC Ready" : "No eUICC"}
          </StatusPill>
        }
        action={
          <div className="flex flex-wrap items-center gap-1.5">
            <div className="inline-flex rounded-lg border border-rule bg-fill/60 p-0.5" role="group" aria-label="SIM slot">
              {([1, 2] as const).map((n) => (
                <button
                  key={n}
                  type="button"
                  aria-pressed={slot === n}
                  onClick={() => { setSlot(n); setEditingIccid(null); setArmedDelete(null); }}
                  className={`og-btn og-btn-sm ${slot === n ? "og-btn-primary" : "og-btn-ghost"}`}
                >
                  Slot {n}
                </button>
              ))}
            </div>
            <button type="button" disabled={esimQ.isFetching || busy != null} onClick={() => void esimQ.refetch()} className="og-btn og-btn-sm">
              <RefreshCw className={`h-3.5 w-3.5 ${esimQ.isFetching ? "animate-spin" : ""}`} aria-hidden />
              Refresh
            </button>
          </div>
        }
      >
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          <MetricTile label="EID" value={data?.eid ?? NO_DATA} hint={`SIM Slot ${data?.slot ?? slot}`} mono />
          <MetricTile label="SGP.22 SVN" value={data?.svn ?? NO_DATA} hint={data?.supported === false ? "Unsupported" : "LPAd v2.x"} mono />
          <MetricTile
            label="Installed Profiles"
            value={String(profiles.length)}
            hint={`${data?.pendingNotifications ?? 0} pending SM-DP+ notifications`}
            tone={euiccPresent ? "accent" : "neutral"}
          />
        </div>

        {data && !euiccPresent && (
          <div role="status" className="mt-3 flex items-start gap-2.5 rounded-xl border border-rule bg-fill/60 p-3 text-xs text-ink-2">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-accent" aria-hidden />
            <div>
              <div className="font-semibold text-ink">No eUICC active on Slot {data.slot}</div>
              <p className="mt-0.5 text-muted">
                {data.reason || "Insert an eUICC-capable SIM or switch slots to manage SGP.22 profiles."}
              </p>
            </div>
          </div>
        )}
      </StudioCard>

      <StudioCard title="Install Profile (SM-DP+ Activation Code)" subtitle="Download & bind an SGP.22 profile via ES9+ HTTPS">
        <form onSubmit={handleInstall} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <div className="space-y-1 sm:col-span-2">
              <label htmlFor="esim-activation-code" className="block text-muted">
                Activation Code (<span className="font-mono">LPA:1$...</span>)
              </label>
              <input
                id="esim-activation-code"
                value={activationCode}
                onChange={(e) => setActivationCode(e.target.value)}
                placeholder="LPA:1$smdp.carrier.example$MATCHING-ID"
                disabled={!euiccPresent || busy != null}
                className="og-input font-mono"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="esim-confirmation-code" className="block text-muted">Confirmation Code (optional)</label>
              <input
                id="esim-confirmation-code"
                value={confirmationCode}
                onChange={(e) => setConfirmationCode(e.target.value)}
                placeholder="Optional PIN"
                disabled={!euiccPresent || busy != null}
                className="og-input font-mono"
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] text-muted">
              {euiccPresent ? `Target eUICC: Slot ${slot}` : "Profile installation unlocks when an eUICC is present."}
            </span>
            <button type="submit" disabled={!euiccPresent || busy != null || !activationCode.trim()} className="og-btn og-btn-primary og-btn-sm">
              <Download className="h-3.5 w-3.5" aria-hidden />
              {busy === "download" ? "Installing…" : "Install Profile"}
            </button>
          </div>
        </form>
      </StudioCard>

      <StudioCard title={`Installed eSIM Profiles (${profiles.length})`} subtitle="Enable, disable, rename, or remove operational eUICC profiles">
        {profiles.length === 0 ? (
          <div className="rounded-xl border border-rule bg-fill/40 px-3 py-5 text-center text-xs text-muted">
            {euiccPresent ? "No profiles installed on this eUICC yet." : "No profiles to display while eUICC is absent."}
          </div>
        ) : (
          <div className="space-y-2.5 text-xs">
            {profiles.map((p) => {
              const isEnabled = p.profileState === "enabled";
              const isEditing = editingIccid === p.iccid;
              const isArmed = armedDelete === p.iccid;
              const title = p.profileNickname || p.profileName || p.serviceProviderName || "eSIM Profile";
              const meta = [p.serviceProviderName, p.profileName, p.profileClass].filter(Boolean).join(" · ");

              return (
                <div key={p.iccid} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rule bg-raised/60 p-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-ink">{title}</span>
                      <StatusPill tone={isEnabled ? "good" : "neutral"} dot>{isEnabled ? "enabled" : "disabled"}</StatusPill>
                    </div>
                    {meta && <div className="truncate text-[11px] text-muted">{meta}</div>}
                    <div className="tabular font-mono text-[11px] text-ink-2">ICCID {p.iccid}</div>

                    {isEditing && (
                      <div className="mt-2 flex flex-wrap items-center gap-1.5">
                        <label htmlFor={`nick-${p.iccid}`} className="sr-only">Profile nickname for {p.iccid}</label>
                        <input
                          id={`nick-${p.iccid}`}
                          value={nickDraft}
                          onChange={(e) => setNickDraft(e.target.value)}
                          placeholder="Nickname (max 64 chars)"
                          maxLength={64}
                          className="og-input max-w-xs"
                        />
                        <button
                          type="button"
                          disabled={busy != null}
                          onClick={() =>
                            void run(`nick-${p.iccid}`, () => setEsimNickname({ iccid: p.iccid, nickname: nickDraft.trim(), slot }), "eSIM nickname updated", () => setEditingIccid(null))
                          }
                          className="og-btn og-btn-primary og-btn-sm"
                        >
                          <Check className="h-3.5 w-3.5" aria-hidden />Save
                        </button>
                        <button type="button" onClick={() => setEditingIccid(null)} className="og-btn og-btn-ghost og-btn-sm" aria-label="Cancel nickname edit">
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      disabled={busy != null}
                      onClick={() => { setArmedDelete(null); setEditingIccid(p.iccid); setNickDraft(p.profileNickname ?? p.profileName ?? ""); }}
                      className="og-btn og-btn-ghost og-btn-sm"
                      aria-label={`Edit nickname for ${title}`}
                    >
                      <Pencil className="h-3.5 w-3.5" aria-hidden />Rename
                    </button>
                    <button type="button" disabled={busy != null} onClick={() => toggleProfile(p)} className={`og-btn og-btn-sm ${isEnabled ? "" : "og-btn-primary"}`}>
                      <Power className="h-3.5 w-3.5" aria-hidden />
                      {busy === `toggle-${p.iccid}` ? "Applying…" : isEnabled ? "Disable" : "Enable"}
                    </button>
                    {!isArmed ? (
                      <button
                        type="button"
                        disabled={busy != null || isEnabled}
                        title={isEnabled ? "Disable profile before deleting" : "Delete profile"}
                        onClick={() => setArmedDelete(p.iccid)}
                        className="og-btn og-btn-ghost og-btn-sm text-bad-ink"
                        aria-label={`Delete ${title}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    ) : (
                      <div className="inline-flex items-center gap-1 rounded-lg border border-bad/40 bg-bad-soft px-1.5 py-0.5">
                        <button
                          type="button"
                          disabled={busy != null}
                          onClick={() => void run(`del-${p.iccid}`, () => deleteEsimProfile(p.iccid, slot), "eSIM profile deleted", () => setArmedDelete(null))}
                          className="og-btn og-btn-danger og-btn-sm"
                        >
                          {busy === `del-${p.iccid}` ? "Deleting…" : "Confirm Delete"}
                        </button>
                        <button type="button" onClick={() => setArmedDelete(null)} className="og-btn og-btn-ghost og-btn-sm">Cancel</button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </StudioCard>
    </div>
  );
}
