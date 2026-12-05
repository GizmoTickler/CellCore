import React from "react";
import { Button, Figure, Modal, PortBar } from "../../components/ui";
import { fmtSigned } from "../../lib/format.ts";
import { TIER_LABEL, tierOf } from "../../lib/signal.ts";
import { cn } from "../../lib/utils";

/** RSRP alone as a word, from the shared threshold table (lib/signal.ts). */
export function rsrpWord(v: number | null | undefined): string {
  const tier = tierOf("rsrp", v);
  return tier ? TIER_LABEL[tier] : "No reading";
}

/** An RSRP reading in a table cell: the figure, then a thin bar on the shared RSRP range. */
export function RsrpCell({ value, className }: { value: number | null | undefined; className?: string }) {
  const tier = tierOf("rsrp", value);
  return (
    <span className={cn("flex items-center gap-3", className)} title={tier ? TIER_LABEL[tier] : undefined}>
      <span className={cn("qm-fig qm-fig-cell w-9 shrink-0 text-right", value == null && "text-muted")}>
        <Figure value={value} />
      </span>
      <PortBar rsrp={value} weak={tier === "fair" || tier === "weak"} className="min-w-10 flex-1" />
    </span>
  );
}

/** "+9 dB" against a reference reading, in words when there is nothing to compare. */
export function deltaDb(value: number | null | undefined, reference: number | null | undefined): string | null {
  if (value == null || reference == null) return null;
  return `${fmtSigned(Math.round((value - reference) * 10) / 10, { plus: true })} dB`;
}

/**
 * A stacked form field (label above the control) for dialogs and for small inputs that sit side
 * by side. Page-level settings rows use `Field` from the component set instead.
 */
export function FormField({
  label,
  term,
  hint,
  htmlFor,
  children,
  className,
}: {
  label: string;
  /** The 3GPP or AT name of the value, shown quietly after the label. */
  term?: string;
  hint?: React.ReactNode;
  htmlFor?: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("min-w-0", className)}>
      <label htmlFor={htmlFor} className="mb-1.5 flex items-baseline gap-1.5 text-xs font-[550] text-ink-2">
        {label}
        {term && <span className="font-mono text-2xs font-normal text-muted">{term}</span>}
      </label>
      {children}
      {hint && <div className="mt-1 text-xs text-muted">{hint}</div>}
    </div>
  );
}

/** Confirmation dialog for actions that drop the link or remove data. */
export function ConfirmModal({
  open,
  title,
  body,
  confirmLabel,
  tone = "danger",
  busy,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  body: React.ReactNode;
  confirmLabel: string;
  tone?: "danger" | "primary";
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  return (
    <Modal open={open} onClose={onClose} title={title}>
      <div className="space-y-5">
        <div className="space-y-2 text-sm leading-relaxed text-ink-2">{body}</div>
        <div className="flex flex-col-reverse gap-2 lg:flex-row lg:justify-end">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button variant={tone} onClick={onConfirm} disabled={busy}>
            {confirmLabel}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
