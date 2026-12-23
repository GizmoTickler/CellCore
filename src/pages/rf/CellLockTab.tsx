import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Lock, Unlock } from "lucide-react";
import { KV, KVGrid, QueryErrorBanner, SegmentedTabs, Switch } from "@/components/ui";
import { applyCellLock, applyRadioTuning, clearCellLock, getCellLock, getRadioTuning } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { withTrial, withTuningTrial } from "@/lib/radio-trial";
import type { RadioTuningResponse } from "@/types/cellcore";
import { Fold, TextRow, takeTrial, useRadioRun } from "./radio-ui";
import { parseArfcns, savedText } from "./tuning-fields";

export interface LockPrefill {
  rat: "nr5g" | "lte";
  pci: string;
  arfcn: string;
  band: string;
  scs: string;
}

/** The lock being typed. Lives in the sheet so switching tabs or a refetch never clears it. */
export interface LockForm extends LockPrefill {
  persist: boolean;
  /** Undefined until edited: shows the modem's list. */
  channels?: string;
  radioCycle: boolean;
}

export const EMPTY_LOCK: LockForm = { rat: "nr5g", pci: "", arfcn: "", band: "41", scs: "30", persist: true, radioCycle: true };

interface CellLockResp {
  lteRaw?: string;
  nr5gRaw?: string;
  saveCtrlRaw?: string;
  bypassed?: boolean;
  bypassReason?: string;
  inForce?: boolean;
  schedule?: { enabled?: boolean; startTime?: string; endTime?: string; lteLock?: string; nr5gLock?: string; nrArfcnLock?: string[] };
}

const BYPASS_TEXT: Record<string, string> = {
  deadman: "The lock is lifted for now: the link stayed down with it. It returns when the locked cell is visible again.",
  link_watch: "LinkWatch lifted the lock to get the link back. It returns when the locked cell is visible again.",
  lost: "The modem no longer had the saved lock when the gateway started. It returns when the locked cell is visible.",
};

/** The values after `"<key>",` of a +QNWLOCK reply, or null when the modem did not answer. */
function lockFields(raw: string | undefined, key: string): string[] | null {
  const m = new RegExp(`"${key}",([^\\r\\n]*)`, "i").exec(raw ?? "");
  return m ? m[1].split(",").map((s) => s.trim().replace(/"/g, "")) : null;
}

function lockText(raw: string | undefined, key: "common/5g" | "common/4g"): string {
  const f = lockFields(raw, key);
  if (!f) return NO_DATA;
  if (f[0] === "0" && f.length === 1) return "Unlocked";
  if (key === "common/5g" && f.length === 4) return `PCI ${f[0]} · ARFCN ${f[1]} · ${f[2]} kHz · n${f[3]}`;
  if (key === "common/4g" && f.length === 3) return `PCI ${f[2]} · EARFCN ${f[1]}`;
  return f.join(", ");
}

const persistText = (v: string | undefined) => (v === "1" ? "Survives a restart" : v === "0" ? "Lost at restart" : NO_DATA);

/** The daemon's limits (validate_lte_lock, validate_nr5g_lock). */
function lockErrors(f: LockForm): Partial<Record<"pci" | "arfcn" | "band", string>> {
  const bad = (t: string, max: number) => !/^\d+$/.test(t.trim()) || Number(t) > max;
  const nr = f.rat === "nr5g";
  const out: Partial<Record<"pci" | "arfcn" | "band", string>> = {};
  if (bad(f.pci, nr ? 1007 : 503)) out.pci = `0 to ${nr ? 1007 : 503}`;
  if (bad(f.arfcn, nr ? 3_279_165 : 262_143)) out.arfcn = `0 to ${nr ? 3279165 : 262143}`;
  const b = Number(f.band);
  if (nr && (bad(f.band, 263) || b < 1 || (b > 113 && b < 257))) out.band = "n1 to n113, n257 to n263";
  return out;
}

export function CellLockTab({ form, setForm, confirmSecs, onTrial }: {
  form: LockForm;
  setForm: (next: LockForm) => void;
  confirmSecs: number | undefined;
  onTrial: () => void;
}) {
  const qc = useQueryClient();
  const { busy, run } = useRadioRun();
  const lockQ = useQuery({ queryKey: ["cell-lock-state"], queryFn: () => getCellLock<CellLockResp>() });
  const tuningQ = useQuery({ queryKey: ["cellular-tuning"], queryFn: () => getRadioTuning<RadioTuningResponse>() });
  const set = (patch: Partial<LockForm>) => setForm({ ...form, ...patch });
  const nr = form.rat === "nr5g";
  const errors = lockErrors(form);
  const show = (k: "pci" | "arfcn" | "band") => (form[k].trim() ? errors[k] : undefined);
  const saveCtrl = lockFields(lockQ.data?.saveCtrlRaw, "save_ctrl");
  const nrText = lockText(lockQ.data?.nr5gRaw, "common/5g");
  const lteText = lockText(lockQ.data?.lteRaw, "common/4g");

  const sched = lockQ.data?.schedule;
  const savedNr = Boolean(sched?.nr5gLock);
  const savedLte = Boolean(sched?.lteLock);
  const waiting = !lockQ.data?.bypassed && lockQ.data?.inForce === false && (savedNr || savedLte || (sched?.nrArfcnLock?.length ?? 0) > 0);
  const savedChannels = savedText(tuningQ.data?.tuning, "nr5gEarfcnLock");
  const channels = form.channels ?? savedChannels;
  const parsed = parseArfcns(channels);
  const channelError = typeof parsed === "string" ? parsed : undefined;

  const applyLock = () =>
    run("lock", "The cell lock was not applied", async () => {
      const base = { rat: form.rat, pci: Number(form.pci), arfcn: Number(form.arfcn), persist: form.persist };
      const body = nr ? { ...base, band: Number(form.band), scs: Number(form.scs) } : base;
      const res = await applyCellLock(withTrial(body, confirmSecs));
      void qc.invalidateQueries({ queryKey: ["cell-lock-state"] });
      if (takeTrial(res, nr ? "5G cell lock" : "LTE cell lock")) onTrial();
    });

  const unlock = (rat: "nr5g" | "lte" | "all", label: string) =>
    run(`unlock-${rat}`, "The unlock did not go through", async () => {
      const res = await clearCellLock(withTrial({ rat }, confirmSecs));
      void qc.invalidateQueries({ queryKey: ["cell-lock-state"] });
      if (takeTrial(res, label)) onTrial();
    });

  const applyChannels = () =>
    run("channels", "The channel lock was not applied", async () => {
      const res = await applyRadioTuning(withTuningTrial({ nr5gEarfcnLock: parsed }, form.radioCycle, confirmSecs));
      void qc.invalidateQueries({ queryKey: ["cellular-tuning"] });
      const started = takeTrial(res, (parsed as string[]).length ? "5G channel lock" : "5G channel unlock");
      setForm({ ...form, channels: undefined });
      if (started) onTrial();
    });

  return (
    <div className="space-y-3">
      {(lockQ.error || tuningQ.error) && (
        <QueryErrorBanner
          title="The lock state could not be read"
          error={lockQ.error ?? tuningQ.error}
          onRetry={() => {
            void lockQ.refetch();
            void tuningQ.refetch();
          }}
        />
      )}

      <div className="space-y-2.5 rounded-xl border border-rule bg-raised/60 p-3">
        <KVGrid className="[&_dd]:text-right [&_dt]:shrink-0">
          <KV label="5G lock">{nrText}</KV>
          <KV label="LTE lock">{lteText}</KV>
          <KV label="5G lock after restart" text>{persistText(saveCtrl?.[1])}</KV>
          <KV label="LTE lock after restart" text>{persistText(saveCtrl?.[0])}</KV>
        </KVGrid>
        {lockQ.data?.bypassed && (
          <p className="text-xs text-warn-ink">
            {BYPASS_TEXT[lockQ.data.bypassReason ?? ""] ?? "The lock is lifted for now and returns by itself."}
          </p>
        )}
        {waiting && (
          <p className="text-xs text-muted">
            A lock is saved and waits for its schedule ({sched?.startTime} to {sched?.endTime}).
          </p>
        )}
        <div className="flex flex-wrap gap-1.5">
          {(
            [
              ["nr5g", "Unlock 5G", nrText === "Unlocked" && !savedNr],
              ["lte", "Unlock LTE", lteText === "Unlocked" && !savedLte],
              ["all", "Unlock both", false],
            ] as const
          ).map(([rat, label, nothing]) => (
            <button
              key={rat}
              type="button"
              disabled={busy !== null || nothing}
              onClick={() => void unlock(rat, label)}
              className="og-btn og-btn-sm"
            >
              <Unlock className="h-3.5 w-3.5" aria-hidden />
              {busy === `unlock-${rat}` ? "Unlocking…" : label}
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-2.5 rounded-xl border border-rule bg-raised/60 p-3">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-xs font-semibold text-ink">Lock to one cell</h3>
          <SegmentedTabs
            ariaLabel="Network type"
            options={[{ id: "nr5g", label: "5G" }, { id: "lte", label: "LTE" }]}
            value={form.rat}
            onChange={(rat) => set({ rat })}
          />
        </div>
        <div className="grid grid-cols-2 gap-2.5">
          <TextRow label="PCI" inputMode="numeric" value={form.pci} onChange={(e) => set({ pci: e.target.value })} error={show("pci")} placeholder="214" />
          <TextRow label={nr ? "NR-ARFCN" : "EARFCN"} inputMode="numeric" value={form.arfcn} onChange={(e) => set({ arfcn: e.target.value })} error={show("arfcn")} placeholder={nr ? "520110" : "66786"} />
          {nr && (
            <>
              <TextRow label="Band (n)" inputMode="numeric" value={form.band} onChange={(e) => set({ band: e.target.value })} error={show("band")} placeholder="41" />
              <label className="block space-y-1 text-xs">
                <span className="font-medium text-ink">Subcarrier spacing</span>
                <select value={form.scs} onChange={(e) => set({ scs: e.target.value })} className="og-input font-mono">
                  {[15, 30, 60, 120, 240].map((k) => (
                    <option key={k} value={k}>
                      {k} kHz
                    </option>
                  ))}
                </select>
              </label>
            </>
          )}
        </div>
        <div className="text-xs">
          <Switch checked={form.persist} onChange={(persist) => set({ persist })} label="Keep across restarts" description="The modem stores the lock" />
        </div>
        <button
          type="button"
          disabled={busy !== null || Boolean(errors.pci || errors.arfcn || (nr && errors.band))}
          onClick={() => void applyLock()}
          className="og-btn og-btn-primary w-full"
        >
          <Lock className="h-3.5 w-3.5" aria-hidden />
          {busy === "lock" ? "Locking…" : "Start lock trial"}
        </button>
      </div>

      <Fold title="Lock to 5G channels, any cell" note={tuningQ.data ? savedChannels || "Unlocked" : NO_DATA}>
        <TextRow
          label="Channels (NR-ARFCN)"
          hint="Separate with commas, up to 32. Add :30 for the spacing. Empty removes the lock."
          value={channels}
          onChange={(e) => set({ channels: e.target.value })}
          error={channelError}
          edited={form.channels != null && form.channels !== savedChannels}
          placeholder="501390:30, 126270:15"
        />
        <Switch checked={form.radioCycle} onChange={(radioCycle) => set({ radioCycle })} label="Restart the radio to apply" description="Drops the link for a few seconds" />
        <button
          type="button"
          disabled={busy !== null || Boolean(channelError) || form.channels == null || form.channels.trim() === savedChannels}
          onClick={() => void applyChannels()}
          className="og-btn og-btn-primary w-full"
        >
          {busy === "channels" ? "Applying…" : "Start channel trial"}
        </button>
      </Fold>
    </div>
  );
}
