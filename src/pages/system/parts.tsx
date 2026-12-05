import React from "react";
import { Check } from "lucide-react";
import { cn } from "../../lib/utils";
import type { Tone } from "../../components/ui";

/**
 * One step of a multi-step flow (flash firmware, restore a backup): a number, what the step is
 * for, and its controls. `state` shows where the operator is: done steps get a check, the steps
 * that cannot be used yet are dimmed.
 */
export function Step({
  n,
  title,
  hint,
  state = "current",
  children,
  className,
}: {
  n: number;
  title: React.ReactNode;
  hint?: React.ReactNode;
  state?: "done" | "current" | "todo";
  children?: React.ReactNode;
  className?: string;
}) {
  return (
    <li className={cn("grid grid-cols-[28px_minmax(0,1fr)] gap-x-3 border-t border-rule py-4 first:border-t-0 first:pt-0 last:pb-0", className)} aria-current={state === "current" ? "step" : undefined}>
      <span
        aria-hidden
        className={cn(
          "qm-fig mt-px grid h-6 w-6 place-items-center rounded-[3px] border text-xs",
          state === "done" ? "border-rule-strong text-good-ink" : state === "current" ? "border-ink bg-ink text-paper" : "border-rule-strong text-muted"
        )}
      >
        {state === "done" ? <Check className="h-3.5 w-3.5" /> : n}
      </span>
      <div className="min-w-0">
        <h3 className={cn("font-semibold leading-6", state === "todo" ? "text-ink-2" : "text-ink")}>
          <span className="qm-sr-only">Step {n}: </span>
          {title}
          {state === "done" && <span className="qm-sr-only"> (done)</span>}
        </h3>
        {hint && <p className="mt-0.5 max-w-prose text-xs text-muted">{hint}</p>}
        {children && <div className="mt-3">{children}</div>}
      </div>
    </li>
  );
}

export function Steps({ children, className, label }: { children: React.ReactNode; className?: string; label: string }) {
  return (
    <ol aria-label={label} className={className}>
      {children}
    </ol>
  );
}

/** "just now", "5 min ago", "3 h ago", "2 d ago" from unix seconds. */
export function relativeTime(unixSecs: number | null | undefined, nowMs: number): string {
  if (!unixSecs) return "never";
  const d = Math.max(0, Math.round(nowMs / 1000 - unixSecs));
  if (d < 45) return "just now";
  if (d < 3600) return `${Math.round(d / 60)} min ago`;
  if (d < 86400) return `${Math.round(d / 3600)} h ago`;
  return `${Math.round(d / 86400)} d ago`;
}

/* ───────────────────────── Heat scale ───────────────────────── */

/** Scale shown on the thermal rail (°C). The SDX75 starts throttling in the 90s. */
export const HEAT_MIN = 20;
export const HEAT_MAX = 95;
export const HEAT_WARM = 65;
export const HEAT_HOT = 80;

const clamp01 = (n: number) => Math.max(0, Math.min(1, n));

export function heatPct(celsius: number): number {
  return clamp01((celsius - HEAT_MIN) / (HEAT_MAX - HEAT_MIN)) * 100;
}

export function heatTone(celsius: number | null): Tone {
  if (celsius == null) return "muted";
  return celsius >= HEAT_HOT ? "bad" : celsius >= HEAT_WARM ? "warn" : "good";
}

/** The word that goes with a temperature. */
export function heatWord(celsius: number | null): string {
  if (celsius == null) return "No reading";
  return celsius >= HEAT_HOT ? "Hot" : celsius >= HEAT_WARM ? "Warm" : "Normal";
}

export function heatVerdict(celsius: number | null): { label: string; note: string; tone: Tone } {
  if (celsius == null) return { label: "No sensors", note: "Waiting for thermal data from the modem.", tone: "muted" };
  if (celsius >= HEAT_HOT) return { label: "Running hot", note: "Close to thermal throttling. Check airflow and the enclosure.", tone: "bad" };
  if (celsius >= HEAT_WARM) return { label: "Running warm", note: "Within limits, but above the comfortable range.", tone: "warn" };
  return { label: "Running cool", note: "Every sensor is well below the throttling point.", tone: "good" };
}
