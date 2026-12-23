import { useState } from "react";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import type { MbnProfile } from "@/types/cellcore";
import { NO_DATA } from "@/lib/format";
import { applyMbnTrial, type MbnAction } from "./cellular-actions";
import { ConfirmStrip, Panel, SelectField, TextField } from "./form";
import { intIn, rangeError, useAction } from "./use-form";

/** Carrier profiles stored in the modem. Every change here is on trial and restarts the modem. */
export function MbnPanel({ profiles, autoSel, onClose }: { profiles: MbnProfile[]; autoSel: boolean | null; onClose: () => void }) {
  const { busy, run } = useAction("Carrier profile change failed");
  const active = profiles.find((m) => m.activated) ?? null;
  const selected = profiles.find((m) => m.selected) ?? null;
  const [choice, setChoice] = useState("");
  const [windowSecs, setWindowSecs] = useState("90");
  const [armed, setArmed] = useState<{ action: MbnAction; text: string; label: string } | null>(null);
  const name = choice || selected?.name || "";
  const secs = intIn(windowSecs, 15, 600);
  const blocked = busy != null || secs == null;

  const apply = (action: MbnAction) =>
    void run("mbn", () => applyMbnTrial(action, secs ?? undefined), (note) => note, ["cellular-profiles"], () => {
      setArmed(null);
      onClose();
    });

  return (
    <div className="space-y-3">
      <p className="text-xs text-muted">
        A carrier profile sets voice, band combinations and attach rules. Changing it restarts the modem, which takes the link down for about 75 seconds. The change is reverted unless you keep it.
      </p>
      <Panel
        title="Profiles in the modem"
        aside={<StatusPill tone={autoSel ? "accent" : "neutral"}>{autoSel == null ? `Automatic: ${NO_DATA}` : autoSel ? "Chosen by SIM" : "Chosen by hand"}</StatusPill>}
      >
        {profiles.length === 0 ? (
          <p className="text-muted">The modem reported no carrier profiles.</p>
        ) : (
          <ul className="max-h-56 space-y-1.5 overflow-y-auto" tabIndex={0} aria-label="Carrier profiles">
            {profiles.map((m) => (
              <li key={`${m.index}-${m.name}`} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rule bg-raised/70 px-2.5 py-1.5">
                <span className="min-w-0">
                  <span className="break-all font-mono text-ink">{m.name}</span>
                  <span className="block text-[11px] text-muted">{m.version || NO_DATA} · {m.date || NO_DATA}</span>
                </span>
                <span className="flex gap-1">
                  {m.activated && <StatusPill tone="good">In use</StatusPill>}
                  {m.selected && !m.activated && <StatusPill tone="warn">Loads after restart</StatusPill>}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        {profiles.length > 0 ? (
          <SelectField label="Carrier profile" value={name} onChange={setChoice} options={[...(name ? [] : [["", "Choose a profile"] as const]), ...profiles.map((m) => [m.name, m.name] as const)]} />
        ) : (
          <TextField label="Carrier profile" value={choice} onChange={setChoice} placeholder="ROW_Commercial" />
        )}
        <TextField label="Time to keep the change (seconds)" value={windowSecs} onChange={setWindowSecs} error={rangeError(windowSecs, 15, 600)} hint="Counts from when the link is back" numeric />
      </div>

      {autoSel && <p className="text-xs text-muted">The modem chooses the profile by SIM. Turn automatic off to use one of your own.</p>}
      {armed ? (
        <ConfirmStrip text={armed.text} confirmLabel={armed.label} busy={busy != null} onCancel={() => setArmed(null)} onConfirm={() => apply(armed.action)} />
      ) : (
        <div className="flex flex-wrap items-center justify-end gap-1.5">
          <button
            type="button"
            disabled={blocked}
            onClick={() => setArmed({ action: { action: "deactivate" }, text: `Clear the selected carrier profile${active ? ` (${active.name})` : ""} and restart the modem?`, label: "Deactivate and restart" })}
            className="og-btn og-btn-sm"
          >
            Deactivate
          </button>
          <button
            type="button"
            disabled={blocked || autoSel == null}
            onClick={() =>
              setArmed(
                autoSel
                  ? { action: { action: "autosel", enabled: false }, text: "Stop choosing the profile by SIM and restart the modem?", label: "Turn off and restart" }
                  : { action: { action: "autosel", enabled: true }, text: "Let the modem choose the profile by SIM and restart it?", label: "Turn on and restart" }
              )
            }
            className="og-btn og-btn-sm"
          >
            {autoSel ? "Turn off automatic" : "Turn on automatic"}
          </button>
          <button
            type="button"
            disabled={blocked || !name.trim() || autoSel === true}
            onClick={() => setArmed({ action: { action: "select", profileName: name.trim() }, text: `Load ${name.trim()} and restart the modem?`, label: "Load and restart" })}
            className="og-btn og-btn-primary og-btn-sm"
          >
            Use this profile
          </button>
        </div>
      )}
    </div>
  );
}
