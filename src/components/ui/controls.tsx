import React, { useEffect, useId, useRef, useState } from "react";
import { Check, Copy, Loader2 } from "lucide-react";
import { cn, copyToClipboard } from "../../lib/utils";

/* ───────── Button ───────── */

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "link";
type ButtonSize = "sm" | "md" | "lg";

const BTN: Record<ButtonVariant, string> = {
  primary: "qm-btn-primary",
  secondary: "",
  ghost: "qm-btn-ghost",
  danger: "qm-btn-danger",
  link: "qm-btn-link",
};

/**
 * One primary per view. `secondary` (the default) for everything else that changes something,
 * `ghost` for row, toolbar and icon actions (`destructive` keeps a ghost quiet until hovered),
 * `danger` for what cannot be undone, `link` for navigation written as text. `loading` shows a
 * spinner and blocks a second click.
 */
export function Button({
  children,
  variant = "secondary",
  size = "md",
  className,
  type = "button",
  disabled,
  loading = false,
  iconOnly = false,
  destructive = false,
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; size?: ButtonSize; loading?: boolean; iconOnly?: boolean; destructive?: boolean }) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      data-danger={destructive ? "" : undefined}
      className={cn("qm-btn", BTN[variant], size === "sm" && "qm-btn-sm", size === "lg" && "qm-btn-lg", iconOnly && "qm-btn-icon", className)}
      {...rest}
    >
      {loading && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

/* ───────── Text inputs ───────── */

export function Input({ className, ...rest }: React.InputHTMLAttributes<HTMLInputElement>) {
  return <input className={cn("qm-input", className)} {...rest} />;
}

export function Select({ className, children, ...rest }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select className={cn("qm-input", className)} {...rest}>
      {children}
    </select>
  );
}

export function Textarea({ className, ...rest }: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={cn("qm-input", className)} {...rest} />;
}

/**
 * A form row: label and hint in a 280 px column, the control beside it (stacked below 1024 px).
 * Give the control the same `id` as `htmlFor`; `error` is announced and tied to the control by
 * the id `${htmlFor}-error`, which the control should list in `aria-describedby`.
 */
export function Field({
  label,
  hint,
  htmlFor,
  error,
  edited = false,
  children,
  className,
}: {
  label: React.ReactNode;
  hint?: React.ReactNode;
  htmlFor?: string;
  error?: React.ReactNode;
  /** Shows that the value differs from what is saved. */
  edited?: boolean;
  children: React.ReactNode;
  className?: string;
}) {
  const Label = htmlFor ? "label" : "div";
  return (
    <div className={cn("qm-field", className)}>
      <div>
        <Label {...(htmlFor ? { htmlFor } : {})} className="qm-field-label block">
          {label}
          {edited && <span className="qm-badge ml-2 align-[1px]" data-tone="info">Edited</span>}
        </Label>
        {hint && <div className="qm-field-hint">{hint}</div>}
      </div>
      <div className="min-w-0">
        {children}
        {error && (
          <div className="qm-field-error" id={htmlFor ? `${htmlFor}-error` : undefined} role="alert">
            {error}
          </div>
        )}
      </div>
    </div>
  );
}

/* ───────── Switch and checkbox ───────── */

export function Switch({
  checked,
  onChange,
  disabled = false,
  label,
  description,
  ariaLabel,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label?: string;
  description?: string;
  ariaLabel?: string;
}) {
  const id = useId();
  const control = (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label ? undefined : ariaLabel}
      aria-labelledby={label ? `${id}-l` : undefined}
      aria-describedby={description ? `${id}-d` : undefined}
      disabled={disabled}
      onClick={() => !disabled && onChange(!checked)}
      className="qm-switch qm-hit"
    />
  );
  if (!label && !description) return control;
  return (
    <div className="flex items-center justify-between gap-4">
      <div className="min-w-0">
        {label && (
          <div id={`${id}-l`} className="font-[550] text-ink">
            {label}
          </div>
        )}
        {description && (
          <div id={`${id}-d`} className="mt-0.5 text-xs text-muted">
            {description}
          </div>
        )}
      </div>
      {control}
    </div>
  );
}

export function Checkbox({ className, ...rest }: Omit<React.InputHTMLAttributes<HTMLInputElement>, "type">) {
  return <input type="checkbox" className={cn("qm-check", className)} {...rest} />;
}

/** A checkbox drawn as a labelled key, for sets like radio bands. */
export function Chip({ children, className, ...rest }: Omit<React.InputHTMLAttributes<HTMLInputElement>, "type">) {
  return (
    <label className={cn("qm-chip", className)}>
      <input type="checkbox" className="qm-check" {...rest} />
      {children}
    </label>
  );
}

/* ───────── Segmented control and tabs ───────── */

type Option<T extends string> = { id: T; label: React.ReactNode; icon?: React.ReactNode; badge?: string | number };

function useRoving<T extends string>(options: Array<Option<T>>, value: T, onChange: (id: T) => void) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const onKeyDown = (e: React.KeyboardEvent, index: number) => {
    let next = index;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (index + 1) % options.length;
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (index - 1 + options.length) % options.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = options.length - 1;
    else return;
    e.preventDefault();
    onChange(options[next].id);
    refs.current[next]?.focus();
  };
  const tabIndex = (id: T) => (id === value ? 0 : -1);
  return { refs, onKeyDown, tabIndex };
}

/** One choice out of a few, all visible: a radio group drawn as a segmented control. */
export function SegmentedTabs<T extends string>({
  options,
  value,
  onChange,
  className,
  ariaLabel,
  stretch = false,
}: {
  options: Array<Option<T>>;
  value: T;
  onChange: (id: T) => void;
  className?: string;
  ariaLabel?: string;
  /** Fill the row on phones. */
  stretch?: boolean;
}) {
  const { refs, onKeyDown, tabIndex } = useRoving(options, value, onChange);
  return (
    <div role="radiogroup" aria-label={ariaLabel} className={cn("qm-seg", className)} data-stretch={stretch ? "" : undefined}>
      {options.map((o, i) => (
        <button
          key={o.id}
          ref={(el) => {
            refs.current[i] = el;
          }}
          type="button"
          role="radio"
          aria-checked={o.id === value}
          tabIndex={tabIndex(o.id)}
          onClick={() => onChange(o.id)}
          onKeyDown={(e) => onKeyDown(e, i)}
        >
          {o.icon}
          {o.label}
          {o.badge != null && <span className="qm-fig text-2xs opacity-80">{o.badge}</span>}
        </button>
      ))}
    </div>
  );
}

/** Underline tabs that switch between panels of one view. Pair with `role="tabpanel"` content. */
export function Tabs<T extends string>({
  options,
  value,
  onChange,
  className,
  ariaLabel,
}: {
  options: Array<Option<T>>;
  value: T;
  onChange: (id: T) => void;
  className?: string;
  ariaLabel?: string;
}) {
  const { refs, onKeyDown, tabIndex } = useRoving(options, value, onChange);
  return (
    <ScrollRow className={className}>
      <div role="tablist" aria-label={ariaLabel} className="qm-tabs">
      {options.map((o, i) => (
        <button
          key={o.id}
          ref={(el) => {
            refs.current[i] = el;
          }}
          type="button"
          role="tab"
          aria-selected={o.id === value}
          tabIndex={tabIndex(o.id)}
          onClick={() => onChange(o.id)}
          onKeyDown={(e) => onKeyDown(e, i)}
        >
          {o.label}
          {o.badge != null && <span className="qm-fig ml-1.5 text-2xs text-muted">{o.badge}</span>}
        </button>
      ))}
      </div>
    </ScrollRow>
  );
}

/**
 * A single row that scrolls sideways when it does not fit (tabs, quick-pick chips). The edge
 * with more to see is capped with a chevron stub, so a cut-off item never looks like a mistake.
 * The first child is the scroller.
 */
export function ScrollRow({ children, className }: { children: React.ReactElement; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const [more, setMore] = useState({ l: false, r: false });
  useEffect(() => {
    const el = ref.current?.firstElementChild as HTMLElement | null;
    if (!el) return;
    const update = () => {
      const l = el.scrollLeft > 1;
      const r = el.scrollLeft + el.clientWidth < el.scrollWidth - 1;
      setMore((m) => (m.l === l && m.r === r ? m : { l, r }));
    };
    update();
    el.addEventListener("scroll", update, { passive: true });
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => {
      el.removeEventListener("scroll", update);
      ro.disconnect();
    };
  }, []);
  return (
    <div ref={ref} className={cn("qm-scrollrow", className)} data-more-l={more.l ? "" : undefined} data-more-r={more.r ? "" : undefined}>
      {children}
    </div>
  );
}

/* ───────── Small pieces ───────── */

export function Kbd({ children }: { children: React.ReactNode }) {
  return <kbd className="inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-tag border border-rule px-1 text-2xs font-medium text-muted">{children}</kbd>;
}

export function CopyButton({ value, label, className }: { value: string; label?: string; className?: string }) {
  const [copied, setCopied] = useState(false);
  async function handleCopy() {
    if (!value) return;
    if (await copyToClipboard(value)) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    }
  }
  return (
    <button
      type="button"
      onClick={handleCopy}
      title={copied ? "Copied" : `Copy ${label ?? "value"}`}
      aria-label={copied ? "Copied" : `Copy ${label ?? "value"}`}
      className={cn("qm-hit inline-flex shrink-0 items-center gap-1 rounded-tag px-1 py-0.5 text-2xs font-medium text-muted hover:bg-fill hover:text-ink", className)}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-good-ink" aria-hidden /> : <Copy className="h-3.5 w-3.5" aria-hidden />}
      {label && <span>{copied ? "Copied" : label}</span>}
    </button>
  );
}

/**
 * "Type WORD to continue" for actions that cannot be undone. The caller disables its confirm
 * button until `onMatch(true)`; the field clears itself each time it is mounted.
 */
export function TypedConfirm({ word, onMatch, className }: { word: string; onMatch: (ok: boolean) => void; className?: string }) {
  const [typed, setTyped] = useState("");
  const cb = useRef(onMatch);
  cb.current = onMatch;
  useEffect(() => {
    cb.current(typed.trim().toLowerCase() === word.toLowerCase());
  }, [typed, word]);
  useEffect(() => () => cb.current(false), []);
  return (
    <label className={cn("block text-xs font-[550] text-ink-2", className)}>
      Type <span className="font-mono text-ink">{word}</span> to continue
      <Input
        className="mt-1.5 font-mono"
        value={typed}
        onChange={(e) => setTyped(e.target.value)}
        autoComplete="off"
        autoCapitalize="off"
        spellCheck={false}
        aria-label={`Type ${word} to confirm`}
      />
    </label>
  );
}
