import { useId, useState, type ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import { ApiError } from "@/lib/api/client";
import { NO_DATA } from "@/lib/format";
import { CONFIRM_WINDOWS, radioChangeError, startedTrial } from "@/lib/radio-trial";
import { ingestRadioChange, useRevertStore } from "@/stores/revert-store";
import { useToastStore } from "@/stores/toast-store";

/** Toast for a radio change that did not go through, worded for what the daemon answered. */
export function pushRadioError(fallbackTitle: string, e: unknown) {
  const push = useToastStore.getState().push;
  if (e instanceof ApiError && e.data?.applied === true) {
    // The radio took the change; only what comes after it failed. The trial still runs.
    ingestRadioChange(e.data);
    push("The change is active, but not everything went through", "error", e.message);
  } else if (e instanceof ApiError) {
    const t = radioChangeError(e.status, e.message, e.data);
    push(t.kind === "other" ? fallbackTitle : t.title, "error", t.detail);
  } else {
    push(fallbackTitle, "error", e instanceof Error ? e.message : String(e));
  }
}

/** Runs one mutation at a time and reports its failure. */
export function useRadioRun() {
  const [busy, setBusy] = useState<string | null>(null);
  async function run(key: string, errTitle: string, fn: () => Promise<void>) {
    setBusy(key);
    try {
      await fn();
    } catch (e) {
      pushRadioError(errTitle, e);
    } finally {
      setBusy(null);
    }
  }
  return { busy, run };
}

/** Takes the answer to a change on trial. True when a trial now runs, false when nothing changed. */
export function takeTrial(res: Record<string, unknown>, what: string): boolean {
  ingestRadioChange(res);
  const started = startedTrial(res);
  const note = typeof res.note === "string" ? ` ${res.note}` : "";
  useToastStore
    .getState()
    .push(started ? `${what}: on trial` : `${what}: nothing changed`, started ? "success" : "info", (started ? "Keep or revert it in the bar at the top of the page." : "The modem already has these settings.") + note);
  return started;
}

/** How long a radio change stays on trial. Undefined asks for the gateway's default. */
export function TrialWindowSelect({ value, onChange }: { value: number | undefined; onChange: (secs: number | undefined) => void }) {
  const id = useId();
  const def = useRevertStore((s) => s.defaultSecs);
  return (
    <div className="flex items-center justify-between gap-3 rounded-xl border border-rule bg-raised/60 px-3 py-2 text-xs">
      <div className="min-w-0">
        <label htmlFor={id} className="font-semibold text-ink">
          Time to keep a change
        </label>
        <p id={`${id}-d`} className="mt-0.5 text-muted">
          Changes are undone after this unless you keep them.
        </p>
      </div>
      <select
        id={id}
        aria-describedby={`${id}-d`}
        value={value ?? ""}
        onChange={(e) => onChange(e.target.value ? Number(e.target.value) : undefined)}
        className="og-input !w-auto shrink-0"
      >
        <option value="">{def} s (default)</option>
        {CONFIRM_WINDOWS.filter((s) => s !== def).map((s) => (
          <option key={s} value={s}>
            {s < 120 ? `${s} s` : `${s / 60} min`}
          </option>
        ))}
      </select>
    </div>
  );
}

/** A collapsible group of advanced options. */
export function Fold({ title, note, open, children }: { title: string; note?: ReactNode; open?: boolean; children: ReactNode }) {
  return (
    <details open={open} className="group rounded-xl border border-rule bg-raised/60 text-xs">
      <summary className="flex cursor-pointer list-none items-center gap-2 px-3 py-2.5 font-semibold text-ink [&::-webkit-details-marker]:hidden">
        <span className="min-w-0 flex-1">{title}</span>
        {note != null && <span className="shrink-0 font-normal text-muted">{note}</span>}
        <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted group-open:rotate-180" aria-hidden />
      </summary>
      <div className="space-y-3 border-t border-rule px-3 py-3">{children}</div>
    </details>
  );
}

/** On or off, with neither chosen (and an em dash) while the value is unknown. */
export function OnOff({ label, hint, value, edited, disabled, onChange }: {
  label: string;
  hint?: string;
  value: boolean | null;
  edited?: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
}) {
  const id = useId();
  return (
    <div className="flex items-center justify-between gap-3">
      <div className="min-w-0">
        <div id={id} className="font-medium text-ink">
          {label}
          {edited && <span className="og-badge ml-2" data-tone="info">Edited</span>}
        </div>
        {hint && <div className="mt-0.5 text-muted">{hint}</div>}
      </div>
      <div className="flex shrink-0 items-center gap-2">
        {value == null && (
          <span className="font-mono text-muted" title="Not reported by the modem">
            {NO_DATA}
          </span>
        )}
        <div role="group" aria-labelledby={id} className="inline-flex rounded-lg border border-rule bg-fill p-0.5">
          {[true, false].map((v) => (
            <button
              key={String(v)}
              type="button"
              aria-pressed={value === v}
              disabled={disabled}
              onClick={() => onChange(v)}
              className={
                value === v
                  ? "min-h-7 rounded-md bg-accent px-2.5 font-semibold text-on-accent disabled:opacity-60"
                  : "min-h-7 rounded-md px-2.5 text-ink-2 hover:text-ink disabled:opacity-60"
              }
            >
              {v ? "On" : "Off"}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

/** A labelled text input with its hint and error tied to it. */
export function TextRow({ label, hint, error, edited, ...input }: {
  label: string;
  hint?: ReactNode;
  error?: string;
  edited?: boolean;
} & React.InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <div className="min-w-0 space-y-1 text-xs">
      <label htmlFor={id} className="font-medium text-ink">
        {label}
        {edited && <span className="og-badge ml-2" data-tone="info">Edited</span>}
      </label>
      <input
        id={id}
        autoComplete="off"
        spellCheck={false}
        aria-invalid={error ? true : undefined}
        aria-describedby={`${id}-d`}
        {...input}
        className="og-input scroll-mb-24 font-mono"
      />
      <div id={`${id}-d`} className={error ? "text-bad-ink" : "text-muted"}>
        {error ?? hint}
      </div>
    </div>
  );
}

/** A button that asks once more in place before it runs. */
export function ArmButton({ label, confirmLabel, disabled, onConfirm, icon }: {
  label: string;
  confirmLabel: string;
  disabled?: boolean;
  onConfirm: () => void;
  icon?: ReactNode;
}) {
  const [armed, setArmed] = useState(false);
  if (!armed) {
    return (
      <button type="button" disabled={disabled} onClick={() => setArmed(true)} className="og-btn og-btn-sm">
        {icon}
        {label}
      </button>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5">
      <button type="button" autoFocus onClick={() => setArmed(false)} className="og-btn og-btn-sm">
        Cancel
      </button>
      <button
        type="button"
        disabled={disabled}
        onClick={() => {
          setArmed(false);
          onConfirm();
        }}
        className="og-btn og-btn-danger og-btn-sm"
      >
        {confirmLabel}
      </button>
    </span>
  );
}
