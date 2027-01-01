import React from "react";
import { cn } from "@/lib/utils";

/** 68% / 32% desktop Studio split layout with single-column mobile stack. */
export function StudioSplit({
  main,
  inspector,
  className,
}: {
  main: React.ReactNode;
  inspector: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,68fr)_minmax(310px,32fr)]", className)}>
      <div className="min-w-0 space-y-4">{main}</div>
      <aside className="min-w-0 space-y-4">{inspector}</aside>
    </div>
  );
}

export function StudioCard({
  title,
  subtitle,
  action,
  badge,
  children,
  className,
}: {
  title?: string;
  subtitle?: string;
  action?: React.ReactNode;
  badge?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={cn("og-card p-4 sm:p-5", className)}>
      {(title || action || badge) && (
        <header className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              {title && <h2 className="text-sm font-semibold tracking-[-0.01em] text-ink">{title}</h2>}
              {badge}
            </div>
            {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
          </div>
          {action && <div className="flex shrink-0 items-center gap-1.5">{action}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export type PillTone = "neutral" | "good" | "warn" | "bad" | "accent";

const TONE_CLASS: Record<PillTone, string> = {
  neutral: "bg-fill text-ink-2 border-rule",
  good: "bg-good-soft text-good-ink border-good/35",
  warn: "bg-warn-soft text-warn-ink border-warn/40",
  bad: "bg-bad-soft text-bad-ink border-bad/40",
  accent: "bg-accent-soft text-accent-ink border-accent/40",
};

export function StatusPill({
  tone = "neutral",
  dot = false,
  mono = false,
  children,
  className,
  ...rest
}: {
  tone?: PillTone;
  dot?: boolean;
  mono?: boolean;
  children: React.ReactNode;
  className?: string;
} & React.HTMLAttributes<HTMLSpanElement>) {
  const dotColor =
    tone === "good" ? "bg-good" : tone === "warn" ? "bg-warn" : tone === "bad" ? "bg-bad" : tone === "accent" ? "bg-accent" : "bg-muted";
  return (
    <span
      {...rest}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-[0.01em]",
        mono && "font-mono",
        TONE_CLASS[tone],
        className
      )}
    >
      {dot && <span aria-hidden className={cn("h-1.5 w-1.5 rounded-full", dotColor)} />}
      {children}
    </span>
  );
}

export function MetricTile({
  label,
  value,
  unit,
  hint,
  tone = "neutral",
  mono = false,
}: {
  label: string;
  value: React.ReactNode;
  unit?: string;
  hint?: string;
  tone?: PillTone;
  mono?: boolean;
}) {
  const valTone =
    tone === "good" ? "text-good-ink" : tone === "warn" ? "text-warn-ink" : tone === "bad" ? "text-bad-ink" : "text-ink";
  return (
    <div className="rounded-xl border border-rule bg-raised/70 px-3 py-2.5">
      <div className="text-[11px] font-medium uppercase tracking-[0.04em] text-muted">{label}</div>
      <div className={cn("tabular mt-1 flex items-baseline gap-1 text-lg font-semibold leading-tight", mono && "font-mono text-sm", valTone)}>
        <span className="truncate">{value}</span>
        {unit && <span className="text-xs font-normal text-muted">{unit}</span>}
      </div>
      {hint && <div className="mt-0.5 truncate text-[11px] text-muted">{hint}</div>}
    </div>
  );
}

export function ScrollTableWrap({ children, label }: { children: React.ReactNode; label: string }) {
  return (
    <div
      tabIndex={0}
      role="region"
      aria-label={label}
      className="overflow-x-auto rounded-xl border border-rule focus-visible:outline-2"
    >
      {children}
    </div>
  );
}

export function InlineConfirmBox({
  phrase,
  value,
  onChange,
  label,
  busy,
  onConfirm,
  onCancel,
  confirmLabel = "Confirm",
}: {
  phrase: string;
  value: string;
  onChange: (v: string) => void;
  label: string;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  confirmLabel?: string;
}) {
  const matched = value.trim() === phrase;
  return (
    <div className="space-y-2.5 rounded-xl border border-bad/40 bg-bad-soft p-3 text-xs">
      <div className="font-semibold text-ink">{label}</div>
      <p className="text-bad-ink">
        Type <code className="rounded bg-raised px-1.5 py-0.5 font-mono text-ink">{phrase}</code> to proceed.
      </p>
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={phrase}
        aria-label={`Confirmation phrase ${phrase}`}
        className="og-input font-mono"
      />
      <div className="flex items-center justify-end gap-2">
        <button type="button" onClick={onCancel} className="og-btn og-btn-sm">
          Cancel
        </button>
        <button
          type="button"
          disabled={!matched || busy}
          onClick={onConfirm}
          className="og-btn og-btn-danger og-btn-sm"
        >
          {busy ? "Applying…" : confirmLabel}
        </button>
      </div>
    </div>
  );
}
