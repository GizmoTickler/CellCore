import { useId, type ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";
import { NO_DATA } from "@/lib/format";

interface FieldBase {
  label: string;
  hint?: ReactNode;
  className?: string;
  disabled?: boolean;
}

function FieldFrame({ id, label, hint, error, className, children }: FieldBase & { id: string; error?: string; children: ReactNode }) {
  return (
    <div className={cn("min-w-0 space-y-1 text-xs", className)}>
      <label htmlFor={id} className="block text-muted">{label}</label>
      {children}
      {error ? (
        <p id={`${id}-note`} className="text-[11px] text-bad-ink">{error}</p>
      ) : (
        hint && <p id={`${id}-note`} className="text-[11px] text-muted">{hint}</p>
      )}
    </div>
  );
}

export function TextField({ value, onChange, error, placeholder, numeric = false, mono = true, type, ...base }: FieldBase & {
  type?: "password";
  value: string;
  onChange: (v: string) => void;
  error?: string;
  placeholder?: string;
  numeric?: boolean;
  mono?: boolean;
}) {
  const id = useId();
  return (
    <FieldFrame {...base} id={id} error={error}>
      <input
        id={id}
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        disabled={base.disabled}
        inputMode={numeric ? "numeric" : undefined}
        autoComplete={type ? "new-password" : "off"}
        autoCapitalize="off"
        spellCheck={false}
        aria-invalid={error ? true : undefined}
        aria-describedby={error || base.hint ? `${id}-note` : undefined}
        className={cn("og-input", mono && "font-mono", numeric && "tabular")}
      />
    </FieldFrame>
  );
}

export type Options = ReadonlyArray<readonly [value: string, label: string]>;

/** The options, plus the current value when the daemon holds one that is not in the list. */
export function withStored(options: Options, value: string): Options {
  return !value || options.some(([v]) => v === value) ? options : [...options, [value, value]];
}

export function SelectField({ value, onChange, options, disabledValues, ...base }: FieldBase & {
  value: string;
  onChange: (v: string) => void;
  options: Options;
  disabledValues?: readonly string[];
}) {
  const id = useId();
  return (
    <FieldFrame {...base} id={id}>
      <select
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        disabled={base.disabled}
        aria-describedby={base.hint ? `${id}-note` : undefined}
        className="og-input"
      >
        {options.map(([v, l]) => (
          <option key={v} value={v} disabled={disabledValues?.includes(v) && v !== value}>{l}</option>
        ))}
      </select>
    </FieldFrame>
  );
}

export function CheckField({ label, hint, checked, onChange, disabled, className }: FieldBase & { checked: boolean; onChange: (v: boolean) => void }) {
  const id = useId();
  return (
    <div className={cn("flex min-w-0 items-start gap-2 py-0.5 text-xs", className)}>
      <input
        id={id}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        aria-describedby={hint ? `${id}-note` : undefined}
        className="og-check mt-px shrink-0"
      />
      <div className="min-w-0">
        <label htmlFor={id} className="text-ink">{label}</label>
        {hint && <p id={`${id}-note`} className="text-[11px] text-muted">{hint}</p>}
      </div>
    </div>
  );
}

/** Settings most people never need, closed until asked for. */
export function Disclosure({ title, note, open, children }: { title: string; note?: ReactNode; open?: boolean; children: ReactNode }) {
  return (
    <details open={open} className="group rounded-xl border border-rule">
      <summary className="flex min-h-[36px] cursor-pointer list-none items-center justify-between gap-2 rounded-xl px-3 py-2 text-xs font-semibold text-ink [&::-webkit-details-marker]:hidden">
        <span>{title}</span>
        <span className="flex min-w-0 items-center gap-1.5 font-normal text-muted">
          {note && <span className="truncate">{note}</span>}
          <ChevronDown className="h-3.5 w-3.5 shrink-0 transition-transform group-open:rotate-180" aria-hidden />
        </span>
      </summary>
      <div className="space-y-2.5 border-t border-rule p-3">{children}</div>
    </details>
  );
}

export function Panel({ title, aside, children, className }: { title?: string; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cn("space-y-2.5 rounded-xl border border-rule bg-fill/40 p-3 text-xs", className)}>
      {(title || aside) && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          {title && <h3 className="font-semibold text-ink">{title}</h3>}
          {aside && <div className="flex flex-wrap items-center gap-1.5">{aside}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

/** Label and value rows. An absent value reads as "no data", never as off or zero. */
export function Rows({ items, className }: { items: ReadonlyArray<readonly [label: string, value: ReactNode]>; className?: string }) {
  return (
    <dl className={cn("space-y-1.5 text-xs", className)}>
      {items.map(([label, value]) => (
        <div key={label} className="flex items-baseline justify-between gap-3">
          <dt className="shrink-0 text-muted">{label}</dt>
          <dd className="tabular min-w-0 break-words text-right font-mono text-ink">{value == null || value === "" ? NO_DATA : value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** A second, explicit click for something that cannot be taken back quietly. */
export function ConfirmStrip({ text, confirmLabel, busy, onConfirm, onCancel }: {
  text: string; confirmLabel: string; busy: boolean; onConfirm: () => void; onCancel: () => void;
}) {
  return (
    <div role="group" aria-label={confirmLabel} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-bad/40 bg-bad-soft p-2.5 text-xs">
      <span className="min-w-0 flex-1 basis-48 text-bad-ink">{text}</span>
      <span className="flex gap-1.5">
        <button type="button" onClick={onCancel} className="og-btn og-btn-sm">Cancel</button>
        <button type="button" disabled={busy} onClick={onConfirm} className="og-btn og-btn-danger og-btn-sm">{busy ? "Working…" : confirmLabel}</button>
      </span>
    </div>
  );
}
