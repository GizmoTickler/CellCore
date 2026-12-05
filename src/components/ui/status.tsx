import React from "react";
import { AlertTriangle, CheckCircle2, Info, RefreshCw, XCircle } from "lucide-react";
import { cn } from "../../lib/utils";
import { toTone, type Tone } from "./tone";

/* ───────── Badge: a short neutral or status label inside a row ───────── */

/** `neutral` for a category or a role; the status variants only for live state, always with a word. */
export type BadgeVariant = "neutral" | "success" | "info" | "warning" | "danger";

export function Badge({
  children,
  variant = "neutral",
  className,
  dot = false,
}: {
  children: React.ReactNode;
  variant?: BadgeVariant;
  className?: string;
  dot?: boolean;
}) {
  const tone = toTone(variant);
  return (
    <span className={cn("qm-badge", className)} data-tone={tone}>
      {dot && <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden />}
      {children}
    </span>
  );
}

/** A mono tag for a role or a short code: PCC, SCC, IPv6. `solid` marks the primary one. */
export function Tag({ children, solid = false, className }: { children: React.ReactNode; solid?: boolean; className?: string }) {
  return (
    <span className={cn("qm-tag", className)} data-solid={solid ? "" : undefined}>
      {children}
    </span>
  );
}

/* ───────── State: dot + word ───────── */

/** The status mark: an 8 px dot and the word that says what it means. */
export function StateWord({
  tone = "muted",
  children,
  hollow = false,
  className,
}: {
  tone?: Tone;
  children: React.ReactNode;
  /** A hollow dot: the reading is not current (stale, paused). */
  hollow?: boolean;
  className?: string;
}) {
  const t = toTone(tone);
  return (
    <span className={cn("qm-state", className)} data-tone={t}>
      <span className="qm-dot" data-tone={t} data-hollow={hollow ? "" : undefined} aria-hidden />
      {children}
    </span>
  );
}

/** The dot alone, for a place that already carries the word. It does not pulse. */
export function LiveDot({ tone = "good", stale = false, className }: { tone?: Tone; stale?: boolean; className?: string }) {
  return <span className={cn("qm-dot inline-block", className)} data-tone={toTone(tone)} data-hollow={stale ? "" : undefined} aria-hidden />;
}

/* ───────── Callout ───────── */

const CALLOUT_ICON = { info: Info, good: CheckCircle2, warn: AlertTriangle, bad: XCircle } as const;
const CALLOUT_INK = { info: "text-accent", good: "text-good-ink", warn: "text-warn-ink", bad: "text-bad-ink" } as const;

/**
 * The one message block: something the operator should know (info), a result (good), a risk
 * (warn) or a failure (bad). `title` is the sentence; children add detail; `action` is one control.
 */
export function Callout({
  tone = "info",
  title,
  children,
  action,
  className,
  role,
}: {
  tone?: "info" | "good" | "warn" | "bad";
  title?: React.ReactNode;
  children?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
  role?: "alert" | "status" | "note";
}) {
  const Icon = CALLOUT_ICON[tone];
  return (
    <div className={cn("qm-callout", className)} data-tone={tone} role={role ?? (tone === "bad" ? "alert" : undefined)}>
      <Icon className={cn("mt-0.5 h-4 w-4 shrink-0", CALLOUT_INK[tone])} aria-hidden />
      <div className="min-w-0 flex-1">
        {title && <div className="font-[550]">{title}</div>}
        {children && <div className={cn("text-xs text-ink-2 break-words", title && "mt-0.5")}>{children}</div>}
      </div>
      {action && <div className="shrink-0 self-center">{action}</div>}
    </div>
  );
}

/* ───────── Meter: a share of a whole ───────── */

/**
 * A share of a whole (storage, plan, load) or the progress of a running operation. The fill is
 * ink; `warn` and `bad` colour it once a threshold is crossed. `accent` is for progress and for
 * the one bar in a set that is the primary (the PCC in a carrier table), never for a quantity.
 */
export function Meter({
  pct,
  tone = "muted",
  className,
  thin = false,
  label,
}: {
  pct: number;
  tone?: Tone | "accent";
  className?: string;
  thin?: boolean;
  /** Accessible name. Without one the meter is decorative and the number beside it speaks. */
  label?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(pct) ? pct : 0));
  const t = tone === "accent" ? "accent" : tone === "warn" || tone === "bad" ? tone : "muted";
  return (
    <div
      className={cn("qm-meter", className)}
      data-tone={t}
      data-thin={thin ? "" : undefined}
      style={{ "--v": clamped / 100 } as React.CSSProperties}
      {...(label ? { role: "meter", "aria-label": label, "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": Math.round(clamped) } : { "aria-hidden": true })}
    >
      <i />
    </div>
  );
}

/* ───────── Loading, empty, error ───────── */

/** A static block the size of what is loading. It does not animate. */
export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("qm-skel", className)} aria-hidden />;
}

/** What is missing and, when there is one, what to do about it. Left-aligned, no box. */
export function EmptyState({ title, hint, action, className }: { title: string; hint?: React.ReactNode; action?: React.ReactNode; className?: string }) {
  return (
    <div className={cn("py-6", className)}>
      <div className="font-[550] text-ink">{title}</div>
      {hint && <div className="mt-1 max-w-prose text-xs text-muted">{hint}</div>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

/** Inline "this did not load" for a section or a whole view, with a retry. */
export function LoadError({
  title = "Couldn't load this",
  error,
  onRetry,
  className,
}: {
  title?: string;
  error?: unknown;
  onRetry?: () => void;
  className?: string;
}) {
  const detail = error instanceof Error ? error.message : typeof error === "string" ? error : "";
  return (
    <Callout
      tone="bad"
      className={className}
      title={title}
      action={
        onRetry && (
          <button type="button" className="qm-btn qm-btn-sm" onClick={onRetry}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden /> Retry
          </button>
        )
      }
    >
      {detail || undefined}
    </Callout>
  );
}

type QueryLike = { data: unknown; isError: boolean; error: unknown; refetch: () => unknown };

/**
 * One inline error with Retry for every query in the list that failed and has nothing to show.
 * A background refresh that fails while data is on screen stays quiet (the data is kept).
 */
export function QueryErrors({ queries, className }: { queries: readonly (readonly [label: string, query: QueryLike])[]; className?: string }) {
  const failed = queries.filter(([, q]) => q.isError && q.data === undefined);
  if (failed.length === 0) return null;
  return (
    <LoadError
      className={className}
      title={`Couldn't load ${failed.map(([label]) => label).join(", ")}`}
      error={failed[0][1].error}
      onRetry={() => failed.forEach(([, q]) => void q.refetch())}
    />
  );
}

/**
 * Renders one of loading, error (with retry) or content for a query. Data already on screen is
 * kept when a background refresh fails; the error state is for a view that has nothing to show.
 */
export function QueryBoundary<T>({
  query,
  title,
  skeleton,
  children,
}: {
  query: { data: T | undefined; isLoading: boolean; isError: boolean; error: unknown; refetch: () => unknown };
  title?: string;
  skeleton?: React.ReactNode;
  children: (data: T) => React.ReactNode;
}) {
  if (query.data !== undefined) return <>{children(query.data)}</>;
  if (query.isError) return <LoadError title={title} error={query.error} onRetry={() => void query.refetch()} />;
  if (query.isLoading) return <>{skeleton ?? <Skeleton className="h-40" />}</>;
  return null;
}
