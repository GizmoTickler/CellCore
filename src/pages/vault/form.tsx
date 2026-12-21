/** Shared form pieces for the Vault sheets: labelled fields, drafts, actions with inline confirmation. */
import { useId, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, type ApiRequestOptions } from "@/lib/api";
import { cn } from "@/lib/utils";
import { NO_DATA } from "@/lib/format";
import { InlineConfirmBox } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export type Rec = Record<string, unknown>;
export const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
export const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
export const str = (v: unknown, fb = ""): string => (typeof v === "string" ? v || fb : v != null ? String(v) : fb);
export const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
export const errText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** Whether two addresses reach different servers (scheme, host, port), as the daemon compares them. */
export function serverChanged(before: string, after: string): boolean {
  const origin = (u: string) => {
    try {
      return new URL(u.trim()).origin;
    } catch {
      return null;
    }
  };
  return before !== after && (origin(before) == null || origin(before) !== origin(after));
}

/** The panel asks for the typed phrase itself, next to the button, instead of in the global sheet. */
export const INLINE: ApiRequestOptions = { skipConfirmPrompt: true };

/**
 * Unsaved edits over what the gateway reports. A background refetch updates the untouched fields
 * only. After a save call `settle(edits)` so edits made while it ran are kept.
 */
export function useDraft<T extends object>(server: T) {
  const [edits, setEdits] = useState<Partial<T>>({});
  return {
    v: { ...server, ...edits } as T,
    edits,
    dirty: Object.keys(edits).length > 0,
    set: <K extends keyof T>(key: K, value: T[K]) => setEdits((p) => ({ ...p, [key]: value })),
    settle: (saved: Partial<T>) =>
      setEdits((p) => Object.fromEntries(Object.entries(p).filter(([k, v]) => saved[k as keyof T] !== v)) as Partial<T>),
    reset: () => setEdits({}),
  };
}

interface Ask {
  key: string;
  phrase: string;
  why: string;
  retry: (phrase: string) => void;
}

interface ActOptions {
  /** Success toast; a function can build it from the response. */
  ok?: string;
  keys?: string[][];
  fail?: string;
  /** Runs after the listed queries were refetched. */
  done?: () => void;
}

/**
 * Runs one action at a time. A 428 that names its phrase becomes `ask`, shown by `ServerConfirm`
 * under the control that caused it; the phrase and the reason are the gateway's own.
 */
export function useAction() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [ask, setAsk] = useState<Ask | null>(null);

  const act = async (key: string, fn: (confirm?: string) => Promise<unknown>, opts: ActOptions = {}, phrase?: string): Promise<boolean> => {
    setBusy(key);
    try {
      await fn(phrase);
      setAsk(null);
      if (opts.ok) push(opts.ok, "success");
      await Promise.all((opts.keys ?? []).map((k) => qc.invalidateQueries({ queryKey: k })));
      opts.done?.();
      return true;
    } catch (e) {
      const wanted = e instanceof ApiError && e.status === 428 ? str(e.data?.confirm) : "";
      if (wanted && !phrase) {
        setAsk({ key, phrase: wanted, why: errText(e), retry: (p) => void act(key, fn, opts, p) });
      } else {
        push(opts.fail ?? "That did not work", "error", errText(e));
      }
      return false;
    } finally {
      setBusy(null);
    }
  };
  return { busy, act, ask, cancelAsk: () => setAsk(null) };
}

type Action = ReturnType<typeof useAction>;

/** Mount with `key` set to the phrase's action so a new question starts empty. */
export function ServerConfirm({ action, forKey, label, confirmLabel }: { action: Action; forKey: string; label?: string; confirmLabel?: string }) {
  const ask = action.ask?.key === forKey ? action.ask : null;
  return ask ? (
    <PhraseConfirm key={ask.phrase} phrase={ask.phrase} label={label ?? ask.why} confirmLabel={confirmLabel} busy={action.busy === forKey} onCancel={action.cancelAsk} onConfirm={() => ask.retry(ask.phrase)} />
  ) : null;
}

/** `InlineConfirmBox` that keeps the typed text itself. */
export function PhraseConfirm(props: { phrase: string; label: string; confirmLabel?: string; busy?: boolean; onConfirm: () => void; onCancel: () => void }) {
  const [typed, setTyped] = useState("");
  return <InlineConfirmBox {...props} value={typed} onChange={setTyped} />;
}

/** A second click on the same spot, for removals that need no typed phrase. */
export function ConfirmButton({ label, confirmLabel, ariaLabel, disabled, onConfirm, children }: { label?: string; confirmLabel: string; ariaLabel?: string; disabled?: boolean; onConfirm: () => void; children?: React.ReactNode }) {
  const [armed, setArmed] = useState(false);
  if (!armed) {
    return (
      <button type="button" disabled={disabled} aria-label={ariaLabel} onClick={() => setArmed(true)} className="og-btn og-btn-ghost og-btn-sm text-bad-ink">
        {children ?? label}
      </button>
    );
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <button type="button" onClick={() => setArmed(false)} className="og-btn og-btn-sm">Keep</button>
      <button type="button" autoFocus disabled={disabled} onClick={() => { setArmed(false); onConfirm(); }} className="og-btn og-btn-danger og-btn-sm">{confirmLabel}</button>
    </span>
  );
}

interface FieldBase {
  label: string;
  hint?: string;
  error?: string | null;
  className?: string;
}

function FieldShell({ label, hint, error, className, children }: FieldBase & { children: (a: { id: string; describedBy?: string }) => React.ReactNode }) {
  const id = useId();
  const note = error || hint;
  return (
    <div className={cn("min-w-0 space-y-1 text-xs", className)}>
      <label htmlFor={id} className="block text-muted">{label}</label>
      {children({ id, describedBy: note ? `${id}-n` : undefined })}
      {note && <div id={`${id}-n`} className={cn("text-[11px]", error ? "text-bad-ink" : "text-muted")}>{note}</div>}
    </div>
  );
}

export function TextField({ label, hint, error, className, value, onChange, mono = true, ...rest }: FieldBase & { value: string; onChange: (v: string) => void; mono?: boolean } & Omit<React.InputHTMLAttributes<HTMLInputElement>, "value" | "onChange" | "className">) {
  return (
    <FieldShell {...{ label, hint, error, className }}>
      {({ id, describedBy }) => (
        <input id={id} aria-describedby={describedBy} aria-invalid={error ? true : undefined} value={value} onChange={(e) => onChange(e.target.value)} className={cn("og-input", mono && "font-mono tabular")} {...rest} />
      )}
    </FieldShell>
  );
}

/** A whole number inside the range the gateway accepts. */
export const inRange = (v: string, min: number, max: number): boolean => /^\d+$/.test(v.trim()) && Number(v) >= min && Number(v) <= max;

export function NumField({ min, max, value, ...rest }: Omit<React.ComponentProps<typeof TextField>, "min" | "max"> & { min: number; max: number }) {
  return <TextField {...rest} value={value} inputMode="numeric" error={rest.disabled || inRange(value, min, max) ? null : `Enter a whole number from ${min} to ${max}.`} hint={rest.hint ?? `${min} to ${max}`} />;
}

export function SelectField({ label, hint, error, className, value, onChange, options, disabled }: FieldBase & { value: string; onChange: (v: string) => void; options: ReadonlyArray<readonly [value: string, label: string]>; disabled?: boolean }) {
  return (
    <FieldShell {...{ label, hint, error, className }}>
      {({ id, describedBy }) => (
        <select id={id} aria-describedby={describedBy} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)} className="og-input">
          {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      )}
    </FieldShell>
  );
}

export function Check({ label, hint, warn = false, checked, onChange, disabled }: { label: string; hint?: string; warn?: boolean; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  const id = useId();
  return (
    <div className="flex items-start gap-2 text-xs">
      <input id={id} type="checkbox" checked={checked} disabled={disabled} aria-describedby={hint ? `${id}-n` : undefined} onChange={(e) => onChange(e.target.checked)} className="og-check mt-0.5 shrink-0" />
      <div className="min-w-0">
        <label htmlFor={id} className="cursor-pointer text-ink">{label}</label>
        {hint && <div id={`${id}-n`} className={cn("mt-0.5 text-[11px]", warn && checked ? "text-bad-ink" : "text-muted")}>{hint}</div>}
      </div>
    </div>
  );
}

/** A collapsed group for options most people never need. */
export function Disclosure({ title, note, children }: { title: string; note?: React.ReactNode; children: React.ReactNode }) {
  return (
    <details className="rounded-xl border border-rule text-xs">
      <summary className="cursor-pointer rounded-xl px-3 py-2 font-semibold text-ink">
        {title}
        {note != null && <span className="ml-2 font-normal text-muted">{note}</span>}
      </summary>
      <div className="space-y-3 border-t border-rule p-3">{children}</div>
    </details>
  );
}

/** Label and value rows; an empty value reads as an em dash. */
export function Info({ rows, cols = 2 }: { rows: ReadonlyArray<readonly [label: string, value: React.ReactNode]>; cols?: 1 | 2 }) {
  return (
    <dl className={cn("grid grid-cols-1 gap-x-4 gap-y-1 text-xs", cols === 2 && "sm:grid-cols-2")}>
      {rows.map(([label, value]) => (
        <div key={label} className="flex min-w-0 items-baseline justify-between gap-3">
          <dt className="shrink-0 text-muted">{label}</dt>
          <dd className="min-w-0 break-words text-right font-mono tabular text-ink">{value == null || value === "" ? NO_DATA : value}</dd>
        </div>
      ))}
    </dl>
  );
}
