import React, { useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { AlertTriangle, MoreHorizontal, RefreshCw, X } from "lucide-react";
import { GLOSSARY, type GlossaryKey } from "@/lib/glossary";
import { cn } from "@/lib/utils";
import { useToastStore } from "@/stores/toast-store";

const FOCUSABLE_SELECTOR =
  'a[href], area[href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])';

const sheetStack: string[] = [];

/**
 * Right-hand InspectorSheet (desktop) / bottom drawer (<768px).
 * Replaces all centered modals and confirm dialogs across CellCore v4.1.
 */
export function InspectorSheet({
  open,
  onClose,
  title,
  subtitle,
  widthClass = "md:w-[440px] lg:w-[480px]",
  footer,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  widthClass?: string;
  footer?: React.ReactNode;
  children: React.ReactNode;
}) {
  const sheetId = useId();
  const panelRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    sheetStack.push(sheetId);
    const prevActive = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const raf = window.requestAnimationFrame(() => {
      const el = panelRef.current;
      if (!el || el.contains(document.activeElement)) return;
      const first = el.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
      (first ?? el).focus();
    });
    const onKey = (e: KeyboardEvent) => {
      if (sheetStack[sheetStack.length - 1] !== sheetId) return;
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onCloseRef.current();
      } else if (e.key === "Tab") {
        const el = panelRef.current;
        if (!el) return;
        const nodes = Array.from(el.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
        if (nodes.length === 0) {
          e.preventDefault();
          el.focus();
          return;
        }
        const first = nodes[0];
        const last = nodes[nodes.length - 1];
        if (e.shiftKey && (document.activeElement === first || !el.contains(document.activeElement))) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && (document.activeElement === last || !el.contains(document.activeElement))) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener("keydown", onKey);
      const i = sheetStack.lastIndexOf(sheetId);
      if (i >= 0) sheetStack.splice(i, 1);
      if (prevActive?.isConnected) prevActive.focus();
    };
  }, [open, sheetId]);

  if (!open) return null;
  const node = (
    <div
      className="fixed inset-0 z-[70] flex items-end justify-end md:items-stretch"
      style={{ background: "var(--og-scrim)" }}
      onClick={onClose}
    >
      <aside
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${sheetId}-title`}
        tabIndex={-1}
        className={cn(
          "og-glass flex max-h-[88dvh] w-full flex-col overflow-hidden rounded-t-2xl md:h-full md:max-h-none md:rounded-none md:rounded-l-2xl focus:outline-none",
          widthClass
        )}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex shrink-0 items-start justify-between gap-3 border-b border-rule px-5 py-4">
          <div className="min-w-0">
            <h2 id={`${sheetId}-title`} className="truncate text-base font-semibold text-ink">
              {title}
            </h2>
            {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={`Close ${title}`}
            className="og-btn og-btn-ghost og-btn-sm !px-2 shrink-0"
          >
            <X className="h-4 w-4" aria-hidden />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 text-sm text-ink-2">{children}</div>
        {footer && (
          <div className="shrink-0 border-t border-rule px-5 py-3 pb-[calc(0.75rem+env(safe-area-inset-bottom))]">
            {footer}
          </div>
        )}
      </aside>
    </div>
  );
  return typeof document !== "undefined" ? createPortal(node, document.body) : node;
}

/** Standard inline error banner replacing silent `.catch(() => {})` swallowers. */
export function QueryErrorBanner({
  title = "Unable to load data",
  error,
  onRetry,
  className,
}: {
  title?: string;
  error: unknown;
  onRetry?: () => void;
  className?: string;
}) {
  if (!error) return null;
  const message = error instanceof Error ? error.message : String(error);
  return (
    <div
      role="alert"
      className={cn(
        "flex flex-wrap items-center justify-between gap-3 rounded-xl border border-bad/40 bg-bad-soft px-3.5 py-2.5 text-xs text-bad-ink",
        className
      )}
    >
      <div className="flex min-w-0 items-start gap-2">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
        <div className="min-w-0">
          <div className="font-semibold text-ink">{title}</div>
          <div className="break-words text-bad-ink">{message}</div>
        </div>
      </div>
      {onRetry && (
        <button type="button" onClick={onRetry} className="og-btn og-btn-sm shrink-0">
          <RefreshCw className="h-3.5 w-3.5" aria-hidden />
          Retry
        </button>
      )}
    </div>
  );
}

export interface MenuItem {
  label: string;
  icon?: React.ReactNode;
  onSelect: () => void;
  danger?: boolean;
  hint?: string;
}

export function Menu({
  label,
  trigger,
  items,
  header,
  align = "right",
  className,
}: {
  label: string;
  trigger: React.ReactNode;
  items: MenuItem[];
  header?: React.ReactNode;
  align?: "left" | "right";
  className?: string;
}) {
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
      <button
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={label}
        title={label}
        onClick={() => setOpen((v) => !v)}
        className={className ?? "og-btn og-btn-ghost og-btn-sm !px-2"}
      >
        {trigger}
      </button>
      {open && (
        <div
          className={cn(
            "og-panel absolute top-full z-50 mt-1.5 min-w-[210px] max-w-[calc(100vw-1.5rem)] p-1 shadow-float",
            align === "right" ? "right-0" : "left-0"
          )}
        >
          {header && (
            <div className="border-b border-rule px-2.5 py-1.5 text-[11px] text-muted">
              {header}
            </div>
          )}
          <div ref={listRef} role="menu" aria-label={label} className={header ? "pt-1" : undefined}>
            {items.map((it) => (
              <button
                key={it.label}
                type="button"
                role="menuitem"
                onClick={() => {
                  setOpen(false);
                  it.onSelect();
                }}
                className={cn(
                  "flex h-9 w-full items-center gap-2.5 rounded-lg px-2.5 text-left text-xs font-medium hover:bg-fill focus-visible:bg-fill",
                  it.danger ? "text-bad-ink" : "text-ink"
                )}
              >
                {it.icon}
                <span className="flex-1">{it.label}</span>
                {it.hint && <span className="text-[11px] text-muted">{it.hint}</span>}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export interface RowAction {
  label: string;
  onSelect: () => void;
  icon?: React.ReactNode;
  danger?: boolean;
  disabled?: boolean;
}

export function RowActions({ actions, subject }: { actions: Array<RowAction | false | null | undefined>; subject: string }) {
  const list = actions.filter((a): a is RowAction => !!a);
  if (list.length === 0) return null;
  if (list.length > 2) {
    return (
      <span className="inline-flex justify-end">
        <Menu
          label={`Actions for ${subject}`}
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
          className={cn("og-btn og-btn-sm", a.danger ? "og-btn-danger" : "og-btn-ghost")}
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
        className="og-panel pointer-events-auto flex items-start gap-2.5 py-2.5 pl-3 pr-2 shadow-float"
      >
        <span
          aria-hidden
          className={cn(
            "mt-1.5 h-2 w-2 shrink-0 rounded-full",
            t.tone === "success" ? "bg-good" : t.tone === "error" ? "bg-bad" : "bg-accent"
          )}
        />
        <div className="min-w-0 flex-1 text-xs">
          <div className="font-semibold text-ink">{t.title}</div>
          {t.description && <div className="mt-0.5 break-words text-ink-2">{t.description}</div>}
        </div>
        <button
          type="button"
          onClick={() => dismiss(t.id)}
          aria-label="Dismiss notification"
          className="og-btn og-btn-ghost og-btn-sm !min-h-6 !px-1.5 shrink-0"
        >
          <X className="h-3.5 w-3.5" aria-hidden />
        </button>
      </div>
    ));
  return (
    <div className="pointer-events-none og-toasts fixed inset-x-3 z-[95] sm:inset-x-auto sm:right-4 sm:w-full sm:max-w-sm">
      <div role="alert" aria-live="assertive" className="flex flex-col gap-2">
        {render(toasts.filter((t) => t.tone === "error"))}
      </div>
      <div role="status" aria-live="polite" className="mt-2 flex flex-col gap-2 empty:mt-0">
        {render(toasts.filter((t) => t.tone !== "error"))}
      </div>
    </div>
  );
}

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
      <button
        type="button"
        className="underline decoration-dotted underline-offset-4 text-inherit"
        aria-expanded={open}
        aria-describedby={open ? id : undefined}
        onClick={() => setOpen((v) => !v)}
      >
        {children ?? entry.term}
      </button>
      {open && (
        <span
          id={id}
          role="tooltip"
          className="og-panel absolute left-0 top-full z-50 mt-1.5 block w-64 max-w-[80vw] p-3 text-left font-sans text-xs font-normal leading-snug text-ink-2 shadow-float"
        >
          <span className="block font-semibold text-ink">{entry.name}</span>
          <span className="mt-1 block">{entry.text}</span>
        </span>
      )}
    </span>
  );
}
