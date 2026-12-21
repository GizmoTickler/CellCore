import { useId, useState, type InputHTMLAttributes, type ReactNode } from "react";
import { ChevronRight } from "lucide-react";
import { Callout, Checkbox } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { formatDateTime, NO_DATA } from "@/lib/format";
import { cn } from "@/lib/utils";
import type { VpnJobReport } from "./types";

interface FieldBase {
  label: string;
  hint?: ReactNode;
  error?: string;
  className?: string;
}

function FieldShell({ id, label, hint, error, className, children }: FieldBase & { id: string; children: ReactNode }) {
  return (
    <div className={cn("min-w-0 space-y-1 text-xs", className)}>
      <label htmlFor={id} className="block font-medium text-ink-2">
        {label}
      </label>
      {children}
      {hint && (
        <div id={`${id}-hint`} className="text-[11px] leading-snug text-muted">
          {hint}
        </div>
      )}
      {error && (
        <div id={`${id}-error`} className="og-field-error">
          {error}
        </div>
      )}
    </div>
  );
}

const describedBy = (id: string, hint: unknown, error: unknown) =>
  [hint ? `${id}-hint` : "", error ? `${id}-error` : ""].filter(Boolean).join(" ") || undefined;

export function TextField({
  label, hint, error, className, value, onChange, multiline = false, ...rest
}: FieldBase & {
  value: string;
  onChange: (v: string) => void;
  multiline?: boolean;
} & Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "onChange" | "className">) {
  const id = useId();
  const common = {
    id,
    value,
    "aria-invalid": error ? true : undefined,
    "aria-describedby": describedBy(id, hint, error),
    autoComplete: rest.type === "password" ? "new-password" : "off",
    spellCheck: false,
    className: "og-input font-mono",
  };
  return (
    <FieldShell id={id} label={label} hint={hint} error={error} className={className}>
      {multiline ? (
        <textarea {...common} rows={2} placeholder={rest.placeholder} disabled={rest.disabled} onChange={(e) => onChange(e.target.value)} />
      ) : (
        <input {...rest} {...common} onChange={(e) => onChange(e.target.value)} />
      )}
    </FieldShell>
  );
}

export function SelectField({
  label, hint, error, className, value, onChange, options, disabled,
}: FieldBase & {
  value: string;
  onChange: (v: string) => void;
  options: ReadonlyArray<readonly [value: string, label: string]>;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <FieldShell id={id} label={label} hint={hint} error={error} className={className}>
      <select
        id={id}
        value={value}
        disabled={disabled}
        aria-describedby={describedBy(id, hint, error)}
        onChange={(e) => onChange(e.target.value)}
        className="og-input"
      >
        {options.map(([v, text]) => (
          <option key={v} value={v}>
            {text}
          </option>
        ))}
      </select>
    </FieldShell>
  );
}

export function CheckField({
  label, hint, checked, onChange, disabled,
}: {
  label: string;
  hint?: ReactNode;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="flex min-w-0 items-start gap-2 text-xs">
      <Checkbox
        id={id}
        className="mt-0.5 shrink-0"
        checked={checked}
        disabled={disabled}
        aria-describedby={hint ? `${id}-hint` : undefined}
        onChange={(e) => onChange(e.target.checked)}
      />
      <div className="min-w-0">
        <label htmlFor={id} className="cursor-pointer text-ink">
          {label}
        </label>
        {hint && (
          <div id={`${id}-hint`} className="text-[11px] leading-snug text-muted">
            {hint}
          </div>
        )}
      </div>
    </div>
  );
}

/** A titled block inside a sheet. */
export function Section({ title, children, aside }: { title: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="space-y-2.5 rounded-xl border border-rule bg-fill/50 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold text-ink">{title}</h3>
        {aside}
      </div>
      {children}
    </section>
  );
}

/** Collapsible group for advanced options and logs. `forceOpen` reveals a field that has an error. */
export function Disclosure({ title, children, forceOpen = false }: { title: string; children: ReactNode; forceOpen?: boolean }) {
  const [wanted, setOpen] = useState(false);
  const open = wanted || forceOpen;
  const id = useId();
  return (
    <div className="rounded-xl border border-rule">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
        className="flex min-h-9 w-full items-center gap-1.5 px-3 text-left text-xs font-semibold text-ink"
      >
        <ChevronRight className={cn("h-3.5 w-3.5 shrink-0 text-muted", open && "rotate-90")} aria-hidden />
        {title}
      </button>
      <div id={id} hidden={!open} className="space-y-2.5 px-3 pb-3 pt-1">
        {open && children}
      </div>
    </div>
  );
}

export function Facts({ rows }: { rows: ReadonlyArray<readonly [label: string, value: ReactNode]> }) {
  return (
    <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
      {rows.map(([label, value]) => (
        <div key={label} className="min-w-0">
          <dt className="text-[11px] text-muted">{label}</dt>
          <dd className="break-words font-mono text-ink">{value === "" || value == null ? NO_DATA : value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Warnings({ items }: { items: string[] }) {
  return items.map((w) => (
    <Callout key={w} tone="warn">
      {w}
    </Callout>
  ));
}

export function LogLines({ lines, label }: { lines: string[]; label: string }) {
  return (
    <pre
      tabIndex={0}
      role="region"
      aria-label={label}
      className="max-h-52 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-rule bg-raised p-2 font-mono text-[10px] leading-relaxed text-ink-2"
    >
      {lines.length ? lines.join("\n") : "No lines yet."}
    </pre>
  );
}

/** The state of the last install or upgrade, with its log. */
export function JobReport({ report, name }: { report: VpnJobReport | undefined; name?: string }) {
  const job = report?.job;
  if (!job) return null;
  const running = job.state === "running";
  const subject = job.package ?? name ?? "Package";
  const version = job.installedAfter ?? job.versionAfter;
  const log = report?.log ?? [];
  return (
    <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3 text-xs" role="status">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold text-ink">
          {subject} {job.action}
        </span>
        <StatusPill tone={running ? "accent" : job.state === "succeeded" ? "good" : "bad"} dot>
          {running ? "Running" : job.state === "succeeded" ? "Succeeded" : "Failed"}
        </StatusPill>
      </div>
      <div className="text-[11px] text-muted">
        {running ? `Started ${formatDateTime(job.startedAt)}` : `Finished ${formatDateTime(job.finishedAt)}`}
        {!running && version ? ` · now at ${version}` : ""}
        {!running && job.exitCode ? ` · exit code ${job.exitCode}` : ""}
      </div>
      {job.message && <div className="break-words text-bad-ink">{job.message}</div>}
      {(running || log.length > 0) &&
        (running ? (
          <LogLines lines={log} label={`${subject} job log`} />
        ) : (
          <Disclosure title="Job log">
            <LogLines lines={log} label={`${subject} job log`} />
          </Disclosure>
        ))}
    </div>
  );
}

/** A destructive action: the button opens what it does and its options in place, then confirms. */
export function DangerAction({
  label, confirmLabel, description, busy, onConfirm, children, disabled,
}: {
  label: string;
  confirmLabel: string;
  description: ReactNode;
  busy: boolean;
  disabled?: boolean;
  onConfirm: () => Promise<unknown>;
  children?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  if (!open) {
    return (
      <button type="button" disabled={busy || disabled} onClick={() => setOpen(true)} className="og-btn og-btn-danger og-btn-sm">
        {label}
      </button>
    );
  }
  return (
    <div role="group" aria-label={label} className="space-y-2.5 rounded-xl border border-bad/40 bg-bad-soft p-3 text-xs">
      <p className="text-ink">{description}</p>
      {children}
      <div className="flex flex-wrap justify-end gap-2">
        <button type="button" disabled={busy} onClick={() => setOpen(false)} className="og-btn og-btn-sm">
          Cancel
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => void onConfirm().then((r) => r !== undefined && setOpen(false))}
          className="og-btn og-btn-danger og-btn-sm"
        >
          {busy ? "Working…" : confirmLabel}
        </button>
      </div>
    </div>
  );
}
