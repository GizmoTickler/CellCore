import React, { useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { MoreHorizontal, X } from "lucide-react";
import { GLOSSARY, type GlossaryKey } from "../../lib/glossary.ts";
import { cn } from "../../lib/utils";
import { useToastStore } from "../../stores/toast-store";

const FOCUSABLE_SELECTOR =
  'a[href], area[href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), button:not([disabled]), iframe, object, embed, [contenteditable="true"], [tabindex]:not([tabindex="-1"])';

const modalStack: string[] = [];

/**
 * A modal dialog. Below 1024 px it is a bottom sheet; above, a centred dialog. Focus moves in,
 * Tab stays inside, Escape and the scrim close it, and focus returns to where it came from.
 * `bare` drops the body padding for content that brings its own rows (lists, menus).
 */
export function Modal({
  open,
  onClose,
  title,
  zIndexClass = "z-[60]",
  size = "md",
  bare = false,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  zIndexClass?: string;
  size?: "md" | "lg";
  bare?: boolean;
  children: React.ReactNode;
}) {
  const modalId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    modalStack.push(modalId);
    const prevActive = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const prevOverflow = document.body.style.overflow;
    if (modalStack.length === 1) {
      document.body.style.overflow = "hidden";
    }

    const focusTimer = window.requestAnimationFrame(() => {
      const container = dialogRef.current;
      if (!container) return;
      if (container.contains(document.activeElement)) return;
      const focusable = container.querySelector<HTMLElement>(
        '[data-autofocus], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [data-modal-body] button:not([disabled]), [data-modal-body] a[href]'
      );
      (focusable ?? container).focus();
    });

    const onKey = (e: KeyboardEvent) => {
      if (modalStack[modalStack.length - 1] !== modalId) return;
      if (e.key === "Escape") {
        e.stopPropagation();
        onCloseRef.current();
      } else if (e.key === "Tab") {
        const container = dialogRef.current;
        if (!container) return;
        const focusables = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
        if (focusables.length === 0) {
          e.preventDefault();
          container.focus();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const activeEl = document.activeElement;
        if (e.shiftKey) {
          if (activeEl === first || activeEl === container || !container.contains(activeEl)) {
            e.preventDefault();
            last.focus();
          }
        } else if (activeEl === last || !container.contains(activeEl)) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.cancelAnimationFrame(focusTimer);
      window.removeEventListener("keydown", onKey);
      const idx = modalStack.lastIndexOf(modalId);
      if (idx >= 0) modalStack.splice(idx, 1);
      if (modalStack.length === 0) {
        document.body.style.overflow = prevOverflow;
      }
      if (prevActive && prevActive.isConnected) {
        prevActive.focus();
      }
    };
  }, [open, modalId]);

  if (!open) return null;
  const dialog = (
    <div className={cn("qm-scrim fixed inset-0 flex items-end justify-center lg:items-center lg:p-4", zIndexClass)} onClick={onClose}>
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${modalId}-t`}
        tabIndex={-1}
        className={cn(
          "qm-sheet flex max-h-[88dvh] w-full flex-col overflow-hidden rounded-t-sheet bg-raised shadow-float focus:outline-none lg:max-h-[85vh] lg:rounded-sheet",
          size === "lg" ? "lg:max-w-2xl" : "lg:max-w-md"
        )}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-rule py-2 pl-5 pr-2">
          <h2 id={`${modalId}-t`} className="text-md font-semibold tracking-[-0.01em] text-ink">
            {title}
          </h2>
          <button type="button" onClick={onClose} aria-label="Close" className="qm-iconbtn qm-touch">
            <X className="h-4 w-4" aria-hidden />
          </button>
        </div>
        <div data-modal-body className={cn("min-h-0 flex-1 overflow-y-auto text-ink-2", bare ? "pb-[env(safe-area-inset-bottom)]" : "px-5 pt-4 pb-[calc(1.25rem+env(safe-area-inset-bottom))]")}>
          {children}
        </div>
      </div>
    </div>
  );
  return typeof document !== "undefined" ? createPortal(dialog, document.body) : dialog;
}

/** A modal whose body is a list of rows (a picker, the phone "More" menu): no body padding. */
export function Sheet(props: Omit<React.ComponentProps<typeof Modal>, "bare">) {
  return <Modal {...props} bare />;
}

/* ───────── Menu ───────── */

export interface MenuItem {
  label: string;
  icon?: React.ReactNode;
  onSelect: () => void;
  danger?: boolean;
  hint?: string;
}

/** A button that opens a short list of actions. Arrow keys move, Escape or a click outside closes. */
export function Menu({ label, trigger, items, align = "right", className }: { label: string; trigger: React.ReactNode; items: MenuItem[]; align?: "left" | "right"; className?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    listRef.current?.querySelector<HTMLElement>("[role=menuitem]")?.focus();
    const onDown = (e: PointerEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onDown);
    return () => document.removeEventListener("pointerdown", onDown);
  }, [open]);
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      setOpen(false);
      ref.current?.querySelector<HTMLElement>("button")?.focus();
      return;
    }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const rows = Array.from(listRef.current?.querySelectorAll<HTMLElement>("[role=menuitem]") ?? []);
    const i = rows.indexOf(document.activeElement as HTMLElement);
    rows[(i + (e.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length]?.focus();
  };
  return (
    <div ref={ref} className="relative" onKeyDown={onKeyDown}>
      <button type="button" aria-haspopup="menu" aria-expanded={open} aria-label={label} title={label} onClick={() => setOpen((v) => !v)} className={className ?? "qm-iconbtn"}>
        {trigger}
      </button>
      {open && (
        <div ref={listRef} role="menu" aria-label={label} className={cn("qm-pop absolute top-full z-40 mt-1.5 min-w-[200px] p-1", align === "right" ? "right-0" : "left-0")}>
          {items.map((it) => (
            <button
              key={it.label}
              type="button"
              role="menuitem"
              onClick={() => {
                setOpen(false);
                it.onSelect();
              }}
              className={cn("qm-touch flex h-9 w-full items-center gap-2.5 rounded-tag px-2.5 text-left hover:bg-fill focus-visible:bg-fill", it.danger ? "text-bad-ink" : "text-ink")}
            >
              {it.icon}
              <span className="flex-1">{it.label}</span>
              {it.hint && <span className="text-2xs text-muted">{it.hint}</span>}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/* ───────── Row actions ───────── */

export interface RowAction {
  label: string;
  /** What the action applies to, for the accessible name: "Edit" + "profile Home 5G". */
  onSelect: () => void;
  icon?: React.ReactNode;
  danger?: boolean;
  disabled?: boolean;
}

/**
 * The actions at the end of a table or list row. One or two show as quiet buttons; three or
 * more fold into a single "more" menu so a row never ends in a run of words. `subject` names
 * the row for screen readers ("profile Home 5G").
 */
export function RowActions({ actions, subject }: { actions: Array<RowAction | false | null | undefined>; subject: string }) {
  const list = actions.filter((a): a is RowAction => !!a);
  if (list.length === 0) return null;
  if (list.length > 2) {
    return (
      <span className="inline-flex justify-end">
        <Menu
          label={`Actions for ${subject}`}
          className="qm-iconbtn"
          trigger={<MoreHorizontal className="h-4 w-4" aria-hidden />}
          items={list.filter((a) => !a.disabled).map((a) => ({ label: a.label, icon: a.icon, onSelect: a.onSelect, danger: a.danger }))}
        />
      </span>
    );
  }
  return (
    <span className="inline-flex items-center justify-end gap-1">
      {list.map((a) => (
        <button
          key={a.label}
          type="button"
          className="qm-btn qm-btn-ghost qm-btn-sm"
          data-danger={a.danger ? "" : undefined}
          disabled={a.disabled}
          onClick={a.onSelect}
          aria-label={`${a.label} ${subject}`}
        >
          {a.icon}
          {a.label}
        </button>
      ))}
    </span>
  );
}

/* ───────── Toasts ───────── */

/**
 * Toasts. The two live regions are always in the DOM (a region inserted together with its first
 * message is not announced reliably): errors go to an assertive `alert` region, everything else
 * to a polite `status` region. Hover or keyboard focus pauses the dismiss timer.
 */
export function ToastViewport() {
  const toasts = useToastStore((s) => s.toasts);
  const dismiss = useToastStore((s) => s.dismiss);
  const pause = useToastStore((s) => s.pause);
  const resume = useToastStore((s) => s.resume);
  const render = (list: typeof toasts) =>
    list.map((t) => (
      <div
        key={t.id}
        onMouseEnter={() => pause(t.id)}
        onMouseLeave={() => resume(t.id)}
        onFocus={() => pause(t.id)}
        onBlur={() => resume(t.id)}
        className="qm-pop pointer-events-auto flex items-start gap-2.5 py-2.5 pl-3 pr-1.5"
      >
        <span aria-hidden className="qm-dot mt-1.5" data-tone={t.tone === "success" ? "good" : t.tone === "error" ? "bad" : "info"} />
        <div className="min-w-0 flex-1">
          <div className="font-[550] text-ink">
            <span className="qm-sr-only">{t.tone === "error" ? "Error: " : t.tone === "success" ? "Done: " : ""}</span>
            {t.title}
          </div>
          {t.description && <div className="mt-0.5 break-words text-xs text-ink-2">{t.description}</div>}
        </div>
        <button type="button" onClick={() => dismiss(t.id)} aria-label="Dismiss notification" className="qm-iconbtn qm-hit !h-7 !w-7 shrink-0">
          <X className="h-3.5 w-3.5" aria-hidden />
        </button>
      </div>
    ));
  return (
    <div className="pointer-events-none fixed bottom-[calc(var(--qm-tabbar-h)+env(safe-area-inset-bottom)+12px)] right-0 z-[95] w-full max-w-sm px-4 lg:bottom-5 lg:right-5 lg:px-0">
      <div role="alert" aria-live="assertive" className="flex flex-col gap-2">
        {render(toasts.filter((t) => t.tone === "error"))}
      </div>
      <div role="status" aria-live="polite" className="mt-2 flex flex-col gap-2 empty:mt-0">
        {render(toasts.filter((t) => t.tone !== "error"))}
      </div>
    </div>
  );
}

/* ───────── Glossary ───────── */

/**
 * A radio term with its plain-language explanation. The label stays as written; activating it
 * (click, tap, Enter or Space) opens a short explanation, Escape or a click elsewhere closes it.
 */
export function Term({ k, children }: { k: GlossaryKey; children?: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const ref = useRef<HTMLSpanElement>(null);
  const entry = GLOSSARY[k];
  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("pointerdown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);
  return (
    <span ref={ref} className="relative inline-block">
      <button type="button" className="qm-term text-inherit [font:inherit] [letter-spacing:inherit] [text-transform:inherit]" aria-expanded={open} aria-describedby={open ? id : undefined} onClick={() => setOpen((v) => !v)}>
        {children ?? entry.term}
      </button>
      {open && (
        <span id={id} role="tooltip" className="qm-pop absolute left-0 top-full z-40 mt-1.5 block w-64 max-w-[80vw] p-3 text-left font-sans text-xs font-normal normal-case leading-snug tracking-normal text-ink-2">
          <span className="block font-semibold text-ink">{entry.name}</span>
          <span className="mt-1 block">{entry.text}</span>
        </span>
      )}
    </span>
  );
}
