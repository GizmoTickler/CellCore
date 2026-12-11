import React from "react";
import { splitUnit } from "../../lib/format.ts";
import { cn } from "../../lib/utils";
import { sectionFor } from "../../lib/nav";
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
  title,
  hint,
  actions,
}: {
  section: Section;
  sub?: string | null;
  title?: React.ReactNode;
  hint?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  const sec = sectionFor(section);
  const description = hint ?? sec.hint;
  return (
    <header className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-rule pb-3">
      <div className="min-w-0">
        <h1 data-route-heading tabIndex={-1} className="text-lg font-semibold text-ink">
          {title ?? sec.label}
        </h1>
        {description && <p className="text-xs text-muted">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </header>
  );
}

/**
 * Two columns from 1024 px (7 / 5, or `ratio="even"`), divided by a rule; a single column of
 * ruled sections below that. Children are the cells, in reading order. Stack several for rows.
 */
export function Cols({
  children,
  ratio = "wide",
  first = false,
  flush = false,
  className,
}: {
  children: React.ReactNode;
  ratio?: "wide" | "even";
  /** The row directly under the page head: no rule above it. */
  first?: boolean;
  /** A page without a page head (Status): the row starts at the top of the page. */
  flush?: boolean;
  className?: string;
}) {
  return (
    <div className={cn("qm-cols", className)} data-ratio={ratio} data-first={first ? "" : undefined} data-flush={flush ? "" : undefined}>
      {children}
    </div>
  );
}

/* ───────── Figures ───────── */

/**
 * A reading with its unit: the figure in mono, the unit in the text face, smaller and muted.
 * Pass `unit`, or a single string such as "31 ms" and the unit is split off. Text that carries
 * no unit comes back as it was, so any value can go through it.
 */
export function Fig({ children, unit, className }: { children: React.ReactNode; unit?: string; className?: string }) {
  let value = children;
  let u = unit ?? "";
  if (!u && typeof children === "string") ({ value, unit: u } = splitUnit(children));
  return (
    <span className={cn("qm-fig", className)}>
      {value}
      {u && <span className="qm-unit">{u}</span>}
    </span>
  );
}

/** A string value with its unit set apart; anything else unchanged. Used by KV, StatTile and tables. */
export function withUnitMark(node: React.ReactNode): React.ReactNode {
  if (typeof node !== "string") return node;
  const { value, unit } = splitUnit(node);
  return unit ? (
    <>
      {value}
      <span className="qm-unit">{unit}</span>
    </>
  ) : (
    node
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
      <dd data-text={text ? "" : undefined}>{text ? children : withUnitMark(children)}</dd>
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
        {sub != null && sub !== "" && (
          <>
            {" "}
            <small>{sub}</small>
          </>
        )}
      </dd>
    </div>
  );
}

/**
 * One headline number with its label and a line of context. No box. A `tone` adds a status word
 * under the number; the number itself is never recoloured.
 */
export function StatTile({
  label,
  value,
  sub,
  rightAction,
  className,
}: {
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  rightAction?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("min-w-0 border-t border-rule pt-3", className)}>
      <div className="flex items-center justify-between gap-2">
        <div className="text-xs text-muted">{label}</div>
        {rightAction}
      </div>
      <div className="qm-fig qm-fig-md mt-1.5 truncate text-ink">{withUnitMark(value)}</div>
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
