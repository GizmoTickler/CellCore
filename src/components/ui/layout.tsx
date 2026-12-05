import React from "react";
import { cn } from "../../lib/utils";
import { sectionFor, subFor } from "../../lib/nav";
import type { Section } from "../../stores/route-store";
import { Button } from "./controls";

/* ───────── Sections ───────── */

/**
 * A section of a page. Not a box: content sits on the page ground and a hairline rule separates
 * it from the section above. Use `Group` when a set of controls needs a visible boundary.
 */
export function Card({ children, className, ...rest }: React.HTMLAttributes<HTMLElement>) {
  return (
    <section className={cn("qm-section", className)} {...rest}>
      {children}
    </section>
  );
}

/**
 * Section heading: an uppercase eyebrow, optional one-line description, and on the right either
 * `meta` (a short fact or a link) or `action` (one or two small controls).
 */
export function CardHeader({
  title,
  subtitle,
  meta,
  action,
  className,
}: {
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  meta?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
  /** Accepted for old call sites; section headings carry no icon. */
  icon?: React.ReactNode;
}) {
  return (
    <div className={cn("mb-3", className)}>
      <div className="qm-sec-h !mb-0 flex-wrap">
        <h2 className="qm-eyebrow">{title}</h2>
        {meta && <div className="qm-meta">{meta}</div>}
        {action && <div className={cn("flex shrink-0 flex-wrap items-center gap-2", !meta && "ml-auto")}>{action}</div>}
      </div>
      {subtitle && <p className="mt-1 max-w-prose text-xs text-muted">{subtitle}</p>}
    </div>
  );
}

/** A bordered group: a set of controls that act together, or content that must read as one object. */
export function Group({ children, className, ...rest }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn("qm-group", className)} {...rest}>
      {children}
    </div>
  );
}

/**
 * Page heading. From 1024 px: the view title, one line of description and the page actions over
 * a strong rule. On phones the title lives in the shell header (so the h1 is visually hidden
 * here) and the sub-view switcher is the header's sheet; only description and actions show.
 */
export function PageHeader({
  section,
  sub,
  title,
  hint,
  actions,
}: {
  section: Section;
  sub?: string | null;
  title?: React.ReactNode;
  hint?: React.ReactNode;
  actions?: React.ReactNode;
  /** Accepted for old call sites; sub-view navigation is the shell's job. */
  onSubChange?: (id: string) => void;
}) {
  const sec = sectionFor(section);
  const active = sec.subs.length ? subFor(section, sub ?? null) : null;
  const description = hint ?? active?.hint ?? sec.hint;
  return (
    <header className="qm-page-head max-lg:block max-lg:border-b-0 max-lg:pb-0">
      <div className="min-w-0">
        <h1 data-route-heading tabIndex={-1} className="max-lg:qm-sr-only">
          {title ?? active?.label ?? sec.label}
        </h1>
        {description && <p className="mt-0.5 text-muted max-lg:mt-0">{description}</p>}
      </div>
      {actions && <div className="ml-auto flex flex-wrap items-center gap-2 max-lg:ml-0 max-lg:mt-3 max-lg:[&>.qm-btn]:flex-1">{actions}</div>}
    </header>
  );
}

/**
 * Two columns from 1024 px (7 / 5, or `ratio="even"`), divided by a rule; a single column of
 * ruled sections below that. Children are the cells, in reading order. Stack several for rows.
 */
export function Cols({ children, ratio = "wide", first = false, className }: { children: React.ReactNode; ratio?: "wide" | "even"; first?: boolean; className?: string }) {
  return (
    <div className={cn("qm-cols", className)} data-ratio={ratio} data-first={first ? "" : undefined}>
      {children}
    </div>
  );
}

/* ───────── Key/value ───────── */

/** A list of label/value rows. `cols` lays the rows out in columns from 640 px. */
export function KVGrid({ children, cols = 1, flush = false, className }: { children: React.ReactNode; cols?: 1 | 2 | 3 | 4; flush?: boolean; className?: string }) {
  return (
    <dl className={cn("qm-kv", className)} data-cols={cols} data-flush={flush ? "" : undefined}>
      {children}
    </dl>
  );
}

/** One row of a `KVGrid`. Values are mono figures by default; `text` sets a value that is words. */
export function KV({ label, children, text = false, className }: { label: React.ReactNode; children: React.ReactNode; text?: boolean; className?: string }) {
  return (
    <div className={className}>
      <dt>{label}</dt>
      <dd data-text={text ? "" : undefined}>{children}</dd>
    </div>
  );
}

/** A grid of small facts (label above value), two per row on phones, `cols` from 640 px. */
export function Facts({ children, cols = 3, className }: { children: React.ReactNode; cols?: 2 | 3; className?: string }) {
  return (
    <dl className={cn("qm-facts", className)} data-cols={cols}>
      {children}
    </dl>
  );
}

export function Fact({ label, children, sub, title }: { label: React.ReactNode; children: React.ReactNode; sub?: React.ReactNode; title?: string }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd title={title}>
        {children}
        {sub != null && sub !== "" && <small>{sub}</small>}
      </dd>
    </div>
  );
}

/** One headline number with its label and a line of context. No box. */
export function StatTile({
  label,
  value,
  sub,
  tone = "neutral",
  rightAction,
  className,
}: {
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  tone?: "neutral" | "cyan" | "emerald" | "amber" | "rose";
  rightAction?: React.ReactNode;
  className?: string;
  /** Accepted for old call sites; stat tiles carry no icon. */
  icon?: React.ReactNode;
}) {
  const ink = tone === "amber" ? "text-warn-ink" : tone === "rose" ? "text-bad-ink" : "text-ink";
  return (
    <div className={cn("min-w-0 border-t border-rule pt-3", className)}>
      <div className="flex items-center justify-between gap-2">
        <div className="text-xs text-muted">{label}</div>
        {rightAction}
      </div>
      <div className={cn("qm-fig qm-fig-md mt-1.5 truncate", ink)}>{value}</div>
      {sub && <div className="mt-1 text-xs text-muted">{sub}</div>}
    </div>
  );
}

/* ───────── Save bar ───────── */

/**
 * Sticky bar that appears while a form has unsaved changes: what changed on the left, Discard
 * and Save on the right. On phones it sits above the tab bar.
 */
export function SaveBar({
  open,
  message = "Unsaved changes",
  detail,
  onSave,
  onDiscard,
  saving = false,
  saveLabel = "Save changes",
  disabled = false,
}: {
  open: boolean;
  message?: React.ReactNode;
  detail?: React.ReactNode;
  onSave: () => void;
  onDiscard?: () => void;
  saving?: boolean;
  saveLabel?: string;
  disabled?: boolean;
}) {
  if (!open) return null;
  return (
    <div className="qm-savebar" role="region" aria-label="Unsaved changes">
      <div className="min-w-0 flex-1">
        <span className="font-[550]">{message}</span>
        {detail && <span className="ml-2 text-xs text-muted max-sm:hidden">{detail}</span>}
      </div>
      {onDiscard && (
        <Button variant="ghost" onClick={onDiscard} disabled={saving}>
          Discard
        </Button>
      )}
      <Button variant="primary" onClick={onSave} loading={saving} disabled={disabled}>
        {saveLabel}
      </Button>
    </div>
  );
}
