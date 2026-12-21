import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { SaveBar, Switch } from "@/components/ui";
import { applyRadioTuning } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { TUNING_TRIAL_NOT_COVERED, tuningTrialSplit, withTuningTrial } from "@/lib/radio-trial";
import { useToastStore } from "@/stores/toast-store";
import type { RadioTuningResponse } from "@/types/cellcore";
import { ArmButton, Fold, OnOff, TextRow, takeTrial, useRadioRun } from "./radio-ui";
import { CARRIER_FIELDS, fieldLabel, POWER_FIELDS, RAT_ORDERS, savedText, tuningPatch, type BoolField, type BoolKey, type TextKey, type TuningDraft } from "./tuning-fields";

/** POST /cellular/tuning: edits are collected and applied together as one trial. */
export function TuningForm({ data, draft, setDraft, confirmSecs, onTrial }: {
  data: RadioTuningResponse | undefined;
  draft: TuningDraft;
  setDraft: (next: TuningDraft) => void;
  confirmSecs: number | undefined;
  onTrial: () => void;
}) {
  const qc = useQueryClient();
  const { busy, run } = useRadioRun();
  const [radioCycle, setRadioCycle] = useState(true);
  const cur = data?.tuning;
  const { patch, errors, count } = tuningPatch(draft, cur);
  const notCovered = data?.trial?.notCovered ?? TUNING_TRIAL_NOT_COVERED;
  const blocked = tuningTrialSplit(Object.keys(patch), notCovered).notCovered;
  const locked = busy !== null || !cur;
  const edited = (k: BoolKey | TextKey) => k in patch || k in errors;
  const noted = (keys: Array<BoolKey | TextKey>) => {
    const n = keys.filter(edited).length;
    return n ? `${n} edited` : undefined;
  };

  const bool = (f: BoolField) => (
    <OnOff
      key={f.key}
      label={f.label}
      hint={f.hint}
      value={draft[f.key] ?? cur?.[f.key] ?? null}
      edited={edited(f.key)}
      disabled={locked}
      onChange={(v) => setDraft({ ...draft, [f.key]: v })}
    />
  );
  const text = (key: TextKey, hint: string, placeholder: string) => (
    <TextRow
      label={fieldLabel(key)}
      hint={hint}
      placeholder={placeholder}
      value={draft[key] ?? savedText(cur, key)}
      error={errors[key]}
      edited={edited(key)}
      disabled={locked}
      onChange={(e) => setDraft({ ...draft, [key]: e.target.value })}
    />
  );

  const apply = () =>
    run("tuning", "The tuning change was not applied", async () => {
      const res = await applyRadioTuning(withTuningTrial(patch, radioCycle, confirmSecs));
      setDraft({});
      void qc.invalidateQueries({ queryKey: ["cellular-tuning"] });
      if (takeTrial(res, "Radio tuning")) onTrial();
    });

  const resetSar = () =>
    run("sar", "The SAR backoff was not reset", async () => {
      await applyRadioTuning({ sarBackoffLockZero: true });
      void qc.invalidateQueries({ queryKey: ["cellular-dsp"] });
      useToastStore.getState().push("SAR backoff set to state 0", "success");
    });

  const order = draft.ratAcqOrder ?? cur?.ratAcqOrder ?? "";
  const offsetNum = Number(draft.eventA3Offset ?? cur?.eventA3Offset ?? NaN);
  const turnsOn = "eventA3Offset" in patch && draft.eventA3Enabled == null && cur?.eventA3Enabled === false;

  return (
    <div className="space-y-3 [&>.og-savebar]:bg-raised!">
      <Fold title="Carriers and MIMO" open note={noted(CARRIER_FIELDS.map((f) => f.key))}>
        {CARRIER_FIELDS.map(bool)}
      </Fold>
      <Fold title="Power and latency" note={noted(POWER_FIELDS.map((f) => f.key))}>
        {POWER_FIELDS.map(bool)}
      </Fold>
      <Fold title="Band and network order" note={noted(["ratAcqOrder", "lteBandPriority", "nr5gBandPriority", "nr5gPrefFreqList"])}>
        <label className="block space-y-1">
          <span className="font-medium text-ink">
            {fieldLabel("ratAcqOrder")}
            {edited("ratAcqOrder") && <span className="og-badge ml-2" data-tone="info">Edited</span>}
          </span>
          <select value={order} disabled={locked} onChange={(e) => setDraft({ ...draft, ratAcqOrder: e.target.value })} className="og-input">
            {!RAT_ORDERS.some((o) => o.value === (cur?.ratAcqOrder ?? "")) && (
              <option value={cur?.ratAcqOrder ?? ""} disabled={!cur?.ratAcqOrder}>
                {cur?.ratAcqOrder ? cur.ratAcqOrder.replace(/:/g, ", ").replace("NR5G", "5G") : NO_DATA}
              </option>
            )}
            {RAT_ORDERS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </label>
        {text("nr5gBandPriority", "First band is tried first, up to 16. Empty clears the list.", "41, 25, 71")}
        {text("lteBandPriority", "First band is tried first, up to 16. Empty clears the list.", "66, 2, 12")}
        {text("nr5gPrefFreqList", "NR-ARFCNs, up to 32. Add :30 for the spacing. Empty clears the list.", "501390:30, 521310:30")}
      </Fold>
      <Fold title="Handover" note={noted(["eventA3Enabled", "eventA3Offset"])}>
        {bool({ key: "eventA3Enabled", label: fieldLabel("eventA3Enabled"), hint: "How much stronger a neighbour must be (event A3)" })}
        {text("eventA3Offset", `Half-dB steps, -30 to 30.${Number.isFinite(offsetNum) && !errors.eventA3Offset ? ` Now ${offsetNum / 2} dB.` : ""}`, "6")}
        {turnsOn && <p className="text-warn-ink">Applying an offset also turns the custom offset on.</p>}
      </Fold>
      <Fold title="SAR backoff">
        <p className="text-muted">
          Sets the transmit power backoff to state 0, no reduction. It applies at once and cannot be tried and undone. Only use it where nobody is close to the antennas.
        </p>
        <ArmButton label="Reset SAR backoff" confirmLabel="Reset now" disabled={busy !== null} onConfirm={() => void resetSar()} />
      </Fold>

      <div className="rounded-xl border border-rule bg-raised/60 px-3 py-2.5 text-xs">
        <Switch
          checked={radioCycle}
          onChange={setRadioCycle}
          label="Restart the radio to apply"
          description="Drops the link for a few seconds. Without it some settings wait for the next radio restart."
        />
        <p className="mt-2 border-t border-rule pt-2 text-muted">Applied without a trial: {notCovered.map(fieldLabel).join(", ")}.</p>
      </div>
      {blocked.length > 0 && (
        <p role="alert" className="text-xs text-bad-ink">
          This gateway cannot try out {blocked.map(fieldLabel).join(", ")}. Discard that change to continue.
        </p>
      )}
      <SaveBar
        open={count > 0}
        message={count === 1 ? "1 change" : `${count} changes`}
        saveLabel="Start trial"
        saving={busy === "tuning"}
        disabled={Object.keys(errors).length > 0 || blocked.length > 0 || Object.keys(patch).length === 0}
        onDiscard={() => setDraft({})}
        onSave={() => void apply()}
      />
    </div>
  );
}
