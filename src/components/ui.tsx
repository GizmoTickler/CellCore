import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { AlertTriangle, Check, Copy, RefreshCw, X } from "lucide-react";
import { playHudNav } from "../lib/hud-fx";
import { TIER_LABEL, overallTier, signalBars } from "../lib/signal.ts";
import { GLOSSARY, type GlossaryKey } from "../lib/glossary.ts";
import { RollingNumber, usePointerGlow, useSpringPill, useSpringRef } from "../lib/motion";
import { cn, copyToClipboard } from "../lib/utils";
import { sectionFor, subFor } from "../lib/nav";
import { hrefFor, type Section } from "../stores/route-store";
import { useToastStore } from "../stores/toast-store";

export { APP_VERSION, BrandLogo, BrandMark } from "./brand";

/* ───────────────────────── Layout ───────────────────────── */

export function Card({ children, className, ...rest }: React.HTMLAttributes<HTMLDivElement>) {
  const cardRef = useRef<HTMLDivElement>(null);
  usePointerGlow(cardRef);
  return (
    <div ref={cardRef} className={cn("qm-card qm-hud-card p-[var(--qm-pad)] transition-colors", className)} {...rest}>
      {children}
    </div>
  );
}

export function CardHeader({
  title,
  subtitle,
  icon,
  action,
  className,
}: {
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  icon?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-3 mb-4", className)}>
      <div className="flex items-start gap-3 min-w-0">
        {icon && (
          <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-ember-soft text-ember-ink">
            {icon}
          </div>
        )}
        <div className="min-w-0">
          <h3 className="qm-display text-[1.12rem] font-semibold leading-snug text-ink">{title}</h3>
          {subtitle && <p className="text-[12.5px] text-muted mt-0.5 leading-snug">{subtitle}</p>}
        </div>
      </div>
      {action && <div className="shrink-0 flex flex-wrap items-center gap-1.5">{action}</div>}
    </div>
  );
}

/**
 * Page header: section eyebrow, large title for the active sub-view, hint, actions.
 * On small screens it also renders the sub-view switcher (the rail is hidden there).
 */
export function PageHeader({
  section,
  sub,
  onSubChange,
  title,
  hint,
  actions,
}: {
  section: Section;
  sub?: string | null;
  onSubChange?: (id: string) => void;
  title?: React.ReactNode;
  hint?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  const sec = sectionFor(section);
  const active = sec.subs.length ? subFor(section, sub ?? null) : null;
  const activeChipRef = useRef<HTMLAnchorElement>(null);
  const subNavRef = useRef<HTMLDivElement>(null);
  const { style: pillStyle, ready: pillReady, pillRef } = useSpringPill(
    subNavRef,
    '[aria-current="page"], [data-active="true"]',
    [sub, sec.route]
  );

  // Keep the active chip in view without animating the page: an instant, horizontal-only scroll
  // of the chip row itself (scrollIntoView would also move the document on some browsers).
  useEffect(() => {
    const chip = activeChipRef.current;
    const row = chip?.closest<HTMLElement>(".qm-subchips");
    if (!chip || !row) return;
    const target = chip.offsetLeft - (row.clientWidth - chip.offsetWidth) / 2;
    row.scrollLeft = Math.max(0, target);
  }, [section, active?.id]);

  return (
    <header className="qm-rise space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="qm-eyebrow flex items-center gap-2">
            <span className="h-1.5 w-1.5 rounded-full qm-sun" />
            {sec.label}
          </div>
          <h1 data-route-heading tabIndex={-1} className="qm-display mt-1.5 text-[2rem] sm:text-[2.4rem] font-semibold leading-[1.05] text-ink">
            {title ?? active?.label ?? sec.label}
          </h1>
          <p className="mt-1.5 text-[13.5px] text-ink-2/80 max-w-xl">{hint ?? active?.hint ?? sec.hint}</p>
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {sec.subs.length > 0 && (
        <nav className="qm-subchips qm-fade-x relative -mx-4 px-4 overflow-x-auto" aria-label={`${sec.label} sections`}>
          <div ref={subNavRef} className="relative flex gap-1.5 w-max py-0.5">
            <span
              ref={pillRef}
              aria-hidden
              className="qm-glass-pill pointer-events-none absolute left-0 top-0 rounded-full"
              style={pillStyle}
            />
            {sec.subs.map((s) => {
              const on = s.id === active?.id;
              return (
                <a
                  key={s.id}
                  ref={on ? activeChipRef : undefined}
                  href={hrefFor(section, s.id)}
                  data-active={on ? "true" : undefined}
                  aria-current={on ? "page" : undefined}
                  onClick={(e) => {
                    if (!on) playHudNav();
                    if (onSubChange) {
                      e.preventDefault();
                      onSubChange(s.id);
                    }
                  }}
                  className={cn(
                    "qm-touch relative z-[1] inline-flex items-center rounded-full border px-3.5 py-1.5 text-[12.5px] font-semibold whitespace-nowrap transition-colors",
                    on
                      ? pillReady
                        ? "border-transparent text-ink"
                        : "border-transparent bg-ink text-paper"
                      : "border-line bg-surface/65 text-ink-2 hover:border-line-strong hover:text-ink"
                  )}
                >
                  {s.label}
                </a>
              );
            })}
          </div>
        </nav>
      )}
    </header>
  );
}

/* ───────────────────────── Atoms ───────────────────────── */

export type BadgeVariant = "neutral" | "success" | "sage" | "info" | "plum" | "warning" | "danger";

const BADGE: Record<BadgeVariant, string> = {
  neutral: "bg-sunk text-ink-2 border-line",
  success: "bg-jade-soft text-jade-ink border-transparent",
  sage: "bg-ember-soft text-ember-ink border-transparent",
  info: "bg-ember-soft text-ember-ink border-transparent",
  plum: "bg-berry-soft text-berry-ink border-transparent",
  warning: "bg-saffron-soft text-saffron-ink border-transparent",
  danger: "bg-crimson-soft text-crimson-ink border-transparent",
};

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
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11.5px] font-semibold leading-[1.15rem] whitespace-nowrap qm-tabular",
        BADGE[variant],
        className
      )}
    >
      {dot && <span className="h-1.5 w-1.5 rounded-full bg-current" />}
      {children}
    </span>
  );
}

export function LiveDot({ tone = "jade", className }: { tone?: "jade" | "ember" | "saffron" | "crimson" | "muted"; className?: string }) {
  const map = {
    jade: "text-jade bg-jade",
    ember: "text-ember bg-ember",
    saffron: "text-saffron bg-saffron",
    crimson: "text-crimson bg-crimson",
    muted: "text-muted bg-muted",
  } as const;
  return <span className={cn("inline-block h-2 w-2 rounded-full qm-live-dot", map[tone], className)} />;
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return (
    <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded-md border border-line-strong bg-raised px-1 text-[10.5px] font-semibold text-ink-2">
      {children}
    </kbd>
  );
}

type ButtonVariant = "primary" | "tier1" | "tier2" | "tier3" | "secondary" | "ghost" | "danger" | "success";
type ButtonSize = "sm" | "md" | "lg";

const BTN: Record<ButtonVariant, string> = {
  primary:
    "bg-ember text-on-ember border border-transparent shadow-[0_6px_16px_-8px_var(--qm-ember)] hover:brightness-[1.06] active:brightness-95",
  tier1:
    "qm-sun-ink text-on-ember border border-transparent shadow-[0_10px_24px_-10px_var(--qm-ember)] hover:brightness-[1.05] active:brightness-95",
  tier2: "bg-ink text-paper border border-transparent hover:opacity-90",
  tier3: "bg-ember-soft text-ember-ink border border-transparent hover:brightness-[0.97]",
  secondary: "bg-raised text-ink border border-line hover:border-line-strong hover:bg-sunk",
  ghost: "bg-transparent text-ink-2 border border-transparent hover:bg-sunk hover:text-ink",
  danger: "bg-crimson text-on-crimson border border-transparent hover:brightness-[1.06]",
  success: "bg-jade text-on-jade border border-transparent hover:brightness-[1.06]",
};

const BTN_SIZE: Record<ButtonSize, string> = {
  sm: "h-8 px-3 text-[12.5px] rounded-full",
  md: "h-9 px-4 text-[13px] rounded-full",
  lg: "h-11 px-5 text-[14px] rounded-2xl",
};

export function Button({
  children,
  variant = "secondary",
  size = "md",
  className,
  type = "button",
  onClick,
  disabled,
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; size?: ButtonSize }) {
  return (
    <button
      type={type}
      disabled={disabled}
      onClick={onClick}
      className={cn(
        "qm-btn qm-spring-press inline-flex items-center justify-center gap-1.5 font-semibold transition-colors cursor-pointer select-none disabled:opacity-45 disabled:cursor-not-allowed whitespace-nowrap",
        size === "lg" && "qm-btn-lg",
        BTN[variant],
        BTN_SIZE[size],
        className
      )}
      {...rest}
    >
      {children}
    </button>
  );
}

export function StatTile({
  label,
  value,
  sub,
  icon,
  tone = "neutral",
  rightAction,
  className,
}: {
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  icon?: React.ReactNode;
  tone?: "neutral" | "cyan" | "emerald" | "amber" | "rose";
  rightAction?: React.ReactNode;
  className?: string;
}) {
  const toneClass: Record<string, string> = {
    neutral: "text-ink",
    cyan: "text-ember-ink",
    emerald: "text-jade-ink",
    amber: "text-saffron-ink",
    rose: "text-crimson-ink",
  };
  const longText = typeof value === "string" && value.length > 14;
  return (
    <div className={cn("qm-subcard p-4 flex flex-col justify-between min-w-0", className)}>
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[12px] font-semibold text-muted truncate">
          {icon && <span className="shrink-0">{icon}</span>}
          <span className="truncate">{label}</span>
        </span>
        {rightAction}
      </div>
      <div
        className={cn(
          "mt-2 qm-display font-semibold truncate leading-none",
          longText ? "text-[1.05rem]" : "text-[1.75rem]",
          toneClass[tone]
        )}
      >
        {value}
      </div>
      {sub && <div className="mt-1.5 text-[11.5px] text-muted truncate">{sub}</div>}
    </div>
  );
}

/** Horizontal meter with tone thresholds. */
export function Meter({
  pct,
  tone = "ember",
  className,
  thin = false,
  shimmer = false,
}: {
  pct: number;
  tone?: "ember" | "sun" | "jade" | "saffron" | "crimson" | "berry" | "muted";
  className?: string;
  thin?: boolean;
  shimmer?: boolean;
}) {
  const clamped = Math.max(0, Math.min(100, pct));
  const fill = {
    ember: "bg-ember",
    sun: "qm-sun",
    jade: "bg-jade",
    saffron: "bg-saffron",
    crimson: "bg-crimson",
    berry: "bg-berry",
    muted: "bg-line-strong",
  }[tone];
  return (
    <div className={cn("rounded-full bg-line/80 overflow-hidden", thin ? "h-1.5" : "h-2.5", className)}>
      <div
        className={cn(
          "h-full rounded-full transition-[width] duration-500 ease-[cubic-bezier(0.22,1,0.36,1)]",
          fill,
          shimmer && clamped > 0 && "qm-energy-shimmer"
        )}
        style={{ width: `${clamped}%` }}
      />
    </div>
  );
}

export function Input({ className, ...rest }: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        "qm-field w-full h-10 rounded-xl border border-line bg-raised px-3.5 text-[16px] sm:text-[13px] text-ink placeholder:text-muted focus:outline-none focus:ring-4 focus:ring-ember/15 focus:border-ember transition-colors",
        className
      )}
      {...rest}
    />
  );
}

export function Select({ className, children, ...rest }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={cn(
        "qm-field w-full h-10 rounded-xl border border-line bg-raised px-3 text-[16px] sm:text-[13px] text-ink focus:outline-none focus:ring-4 focus:ring-ember/15 focus:border-ember transition-colors cursor-pointer",
        className
      )}
      {...rest}
    >
      {children}
    </select>
  );
}

export function SegmentedTabs<T extends string>({
  options,
  value,
  onChange,
  className,
}: {
  options: Array<{ id: T; label: string; icon?: React.ReactNode; badge?: string | number }>;
  value: T;
  onChange: (id: T) => void;
  className?: string;
}) {
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  return (
    <div
      role="tablist"
      className={cn("inline-flex flex-wrap items-center gap-0.5 rounded-full border border-line bg-sunk p-1 max-w-full", className)}
    >
      {options.map((opt, idx) => {
        const active = opt.id === value;
        return (
          <button
            key={opt.id}
            ref={(el) => {
              tabRefs.current[idx] = el;
            }}
            role="tab"
            type="button"
            aria-selected={active}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(opt.id)}
            onKeyDown={(e) => {
              let nextIdx = -1;
              if (e.key === "ArrowRight") nextIdx = (idx + 1) % options.length;
              else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + options.length) % options.length;
              else if (e.key === "Home") nextIdx = 0;
              else if (e.key === "End") nextIdx = options.length - 1;
              if (nextIdx >= 0) {
                e.preventDefault();
                onChange(options[nextIdx].id);
                tabRefs.current[nextIdx]?.focus();
              }
            }}
            className={cn(
              "qm-touch inline-flex items-center justify-center gap-1.5 rounded-full px-3 py-1 text-[12.5px] font-semibold transition-colors cursor-pointer whitespace-nowrap",
              active ? "bg-raised text-ink shadow-[0_2px_8px_-3px_rgba(0,0,0,0.3)]" : "text-muted hover:text-ink"
            )}
          >
            {opt.icon}
            <span>{opt.label}</span>
            {opt.badge !== undefined && opt.badge !== "" && (
              <span
                className={cn(
                  "rounded-full px-1.5 text-[10px] qm-tabular",
                  active ? "bg-ember-soft text-ember-ink" : "bg-sunk text-ink-2"
                )}
              >
                {opt.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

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
  return (
    <div className="flex items-center justify-between gap-3">
      {(label || description) && (
        <div className="min-w-0">
          {label && <div className="text-[13px] font-semibold text-ink">{label}</div>}
          {description && <div className="text-[12px] text-muted mt-0.5">{description}</div>}
        </div>
      )}
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={ariaLabel ?? label}
        disabled={disabled}
        onClick={() => !disabled && onChange(!checked)}
        className={cn(
          "qm-hit relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed",
          checked ? "border-transparent bg-ember" : "border-line-strong bg-sunk"
        )}
      >
        {/* On: thumb in the on-accent colour. Off: an outlined track with a strong thumb, so the
            state reads without relying on a faint grey-on-grey fill. */}
        <span
          className={cn(
            "inline-block h-[1.1rem] w-[1.1rem] rounded-full shadow transition-transform",
            checked ? "bg-on-ember" : "bg-muted",
            checked ? "translate-x-[1.4rem]" : "translate-x-[0.2rem]"
          )}
        />
      </button>
    </div>
  );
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
      className={cn(
        "qm-hit inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-[11px] font-semibold text-muted hover:text-ember-ink hover:bg-ember-soft transition-colors cursor-pointer shrink-0",
        className
      )}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-jade-ink" /> : <Copy className="h-3.5 w-3.5" />}
      {label && <span>{copied ? "Copied" : label}</span>}
    </button>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded-2xl bg-line/70", className)} />;
}

/* ───────────────────────── Signal ───────────────────────── */

export type SignalQuality = { label: string; tone: "jade" | "ember" | "saffron" | "crimson" | "muted"; badge: BadgeVariant };

/** Overall link quality as a labelled badge. Thresholds come from lib/signal.ts (worse of RSRP and SINR). */
export function signalQuality(rsrp: number | null | undefined, sinr?: number | null): SignalQuality {
  const tier = overallTier(rsrp, sinr);
  if (tier == null) return { label: "No signal", tone: "muted", badge: "neutral" };
  if (tier === "weak") return { label: TIER_LABEL[tier], tone: "crimson", badge: "danger" };
  if (tier === "fair") return { label: TIER_LABEL[tier], tone: "saffron", badge: "warning" };
  return { label: TIER_LABEL[tier], tone: "jade", badge: "success" };
}

/** Four-bar signal glyph for headers. Bars follow the shared tier table. */
export function SignalBars({ rsrp, sinr, className }: { rsrp: number | null | undefined; sinr?: number | null; className?: string }) {
  const level = signalBars(rsrp, sinr);
  const q = signalQuality(rsrp, sinr);
  return (
    <span className={cn("inline-flex items-end gap-[2px] h-3.5", className)} role="img" aria-label={level === 0 ? "No signal" : `Signal ${q.label.toLowerCase()}, ${level} of 4 bars`}>
      {[1, 2, 3, 4].map((b) => (
        <span key={b} className={cn("w-[3px] rounded-full", b <= level ? "qm-sun" : "bg-line-strong")} style={{ height: `${25 + b * 18.75}%` }} />
      ))}
    </span>
  );
}

/**
 * Signal dial: outer 260° arc for RSRP, inner ring for SINR, optional peak-hold tick, and the
 * reading in the centre. Both arcs are driven through refs by a spring, so React does not
 * re-render per frame. The glow under each arc is a wider translucent stroke, not an SVG blur
 * filter (a filter re-rasterises on every spring frame). Exposed to assistive tech as one image
 * with a text alternative.
 */
export function SignalDial({
  value,
  min = -125,
  max = -70,
  unit = "dBm",
  caption,
  size = 220,
  onDark = false,
  sinr,
  peakValue,
  activityPct = 0,
  live = true,
}: {
  value: number | null;
  min?: number;
  max?: number;
  unit?: string;
  caption?: React.ReactNode;
  size?: number;
  onDark?: boolean;
  sinr?: number | null;
  peakValue?: number | null;
  activityPct?: number;
  live?: boolean;
}) {
  const gid = useId().replace(/:/g, "");
  const shown = value;
  const sweep = 260;
  const start = 90 + (360 - sweep) / 2; // 140°, SVG 0° = east, clockwise
  const r = 86;
  const sinrR = 68;
  const coreR = 57;
  const c = 100;
  const outerLen = (sweep / 360) * 2 * Math.PI * r;
  const sinrLen = (sweep / 360) * 2 * Math.PI * sinrR;
  const sinrMin = -5;
  const sinrMax = 30;

  const polar = (deg: number, rad: number) => {
    const a = (deg * Math.PI) / 180;
    return [c + rad * Math.cos(a), c + rad * Math.sin(a)] as const;
  };
  const arc = (from: number, to: number, rad: number) => {
    const [x1, y1] = polar(from, rad);
    const [x2, y2] = polar(to, rad);
    const large = to - from > 180 ? 1 : 0;
    return `M ${x1} ${y1} A ${rad} ${rad} 0 ${large} 1 ${x2} ${y2}`;
  };

  const outerFullArc = arc(start, start + sweep, r);
  const sinrFullArc = arc(start, start + sweep, sinrR);

  const rsrpArcRef = useRef<SVGPathElement>(null);
  const rsrpGlowRef = useRef<SVGPathElement>(null);
  const knobRef = useRef<SVGCircleElement>(null);
  const knobHaloRef = useRef<SVGCircleElement>(null);
  const sinrArcRef = useRef<SVGPathElement>(null);
  const sinrGlowRef = useRef<SVGPathElement>(null);

  // Freeze initial SVG attributes so React never overwrites ref-driven spring frames on re-render
  const initGeomRef = useRef<{
    rsrpOffset: string;
    kx: string;
    ky: string;
    sinrOffset: string;
  } | null>(null);
  if (!initGeomRef.current) {
    const initRsrpFrac =
      shown == null ? 0.02 : Math.max(0.02, Math.min(1, (shown - min) / (max - min)));
    const [ikx, iky] = polar(start + sweep * initRsrpFrac, r);
    const initSinrFrac =
      sinr == null ? 0.02 : Math.max(0.02, Math.min(1, (sinr - sinrMin) / (sinrMax - sinrMin)));
    initGeomRef.current = {
      rsrpOffset: (outerLen * (1 - initRsrpFrac)).toFixed(2),
      kx: ikx.toFixed(2),
      ky: iky.toFixed(2),
      sinrOffset: (sinrLen * (1 - initSinrFrac)).toFixed(2),
    };
  }

  const applyRsrp = useCallback(
    (v: number) => {
      const f = Math.max(0.02, Math.min(1, (v - min) / (max - min)));
      const offset = (outerLen * (1 - f)).toFixed(2);
      rsrpArcRef.current?.setAttribute("stroke-dashoffset", offset);
      rsrpGlowRef.current?.setAttribute("stroke-dashoffset", offset);
      const deg = start + sweep * f;
      const a = (deg * Math.PI) / 180;
      const kx = (c + r * Math.cos(a)).toFixed(2);
      const ky = (c + r * Math.sin(a)).toFixed(2);
      knobRef.current?.setAttribute("cx", kx);
      knobRef.current?.setAttribute("cy", ky);
      knobHaloRef.current?.setAttribute("cx", kx);
      knobHaloRef.current?.setAttribute("cy", ky);
    },
    [min, max, outerLen, start]
  );

  const applySinr = useCallback(
    (v: number) => {
      const f = Math.max(0.02, Math.min(1, (v - sinrMin) / (sinrMax - sinrMin)));
      const offset = (sinrLen * (1 - f)).toFixed(2);
      sinrArcRef.current?.setAttribute("stroke-dashoffset", offset);
      sinrGlowRef.current?.setAttribute("stroke-dashoffset", offset);
    },
    [sinrLen]
  );

  useSpringRef(shown, applyRsrp, { stiffness: 170, damping: 24, precision: 0.02 });
  useSpringRef(sinr ?? null, applySinr, { stiffness: 155, damping: 23, precision: 0.02 });

  const wasRsrpNullRef = useRef(shown == null);
  const prevBoundsRef = useRef({ min, max });
  useLayoutEffect(() => {
    const boundsChanged = prevBoundsRef.current.min !== min || prevBoundsRef.current.max !== max;
    prevBoundsRef.current = { min, max };
    if (shown != null && (wasRsrpNullRef.current || boundsChanged)) {
      applyRsrp(shown);
    }
    wasRsrpNullRef.current = shown == null;
  }, [shown, min, max, applyRsrp]);

  const wasSinrNullRef = useRef(sinr == null);
  useLayoutEffect(() => {
    if (sinr != null && wasSinrNullRef.current) {
      applySinr(sinr);
    }
    wasSinrNullRef.current = sinr == null;
  }, [sinr, applySinr]);

  const ticks = [];
  for (let v = min; v <= max; v += 5) {
    const deg = start + ((v - min) / (max - min)) * sweep;
    const major = v % 10 === 0;
    const [x1, y1] = polar(deg, r - 9.5);
    const [x2, y2] = polar(deg, r - (major ? 14.5 : 12));
    ticks.push(
      <line
        key={v}
        x1={x1}
        y1={y1}
        x2={x2}
        y2={y2}
        strokeWidth={major ? 1.5 : 0.95}
        className={onDark ? "stroke-on-ember/35" : "stroke-line-strong"}
        strokeLinecap="round"
      />
    );
  }

  let peakReticle: React.ReactNode = null;
  if (peakValue != null && Number.isFinite(peakValue)) {
    const pf = Math.max(0.02, Math.min(1, (peakValue - min) / (max - min)));
    const pDeg = start + sweep * pf;
    const [px1, py1] = polar(pDeg, r - 8);
    const [px2, py2] = polar(pDeg, r + 8.5);
    const [pdx, pdy] = polar(pDeg, r + 11.5);
    peakReticle = (
      <g opacity={onDark ? 0.78 : 0.72} pointerEvents="none">
        <line
          x1={px1}
          y1={py1}
          x2={px2}
          y2={py2}
          strokeWidth="2"
          strokeLinecap="round"
          className={onDark ? "stroke-on-ember" : "stroke-ember-ink"}
        />
        <circle cx={pdx} cy={pdy} r="1.75" className={onDark ? "fill-on-ember" : "fill-ember-ink"} />
      </g>
    );
  }

  const showBeacon = live !== false && activityPct > 0;
  const beaconOpacity = Math.min(0.45, 0.16 + (Math.min(100, Math.max(0, activityPct)) / 100) * 0.28);

  return (
    <div
      className="relative"
      style={{ width: size, height: size * 0.86 }}
      role="img"
      aria-label={
        shown == null
          ? "Signal strength: no reading"
          : `Signal strength ${shown} ${unit.split(" ")[0]}${sinr != null ? `, SINR ${sinr} dB` : ""}, ${signalQuality(shown, sinr).label.toLowerCase()}`
      }
    >
      <svg viewBox="0 0 200 172" className="w-full h-full overflow-visible" aria-hidden focusable="false">
        <defs>
          <linearGradient id={`dial-${gid}`} x1="0" y1="1" x2="1" y2="0">
            <stop offset="0%" style={{ stopColor: "var(--qm-dial-a)" }} />
            <stop offset="55%" style={{ stopColor: "var(--qm-dial-b)" }} />
            <stop offset="100%" style={{ stopColor: "var(--qm-dial-c)" }} />
          </linearGradient>
          <linearGradient id={`sinr-${gid}`} x1="0" y1="1" x2="1" y2="0">
            <stop offset="0%" style={{ stopColor: "var(--qm-dial-b)" }} />
            <stop offset="100%" style={{ stopColor: "var(--qm-dial-c)" }} />
          </linearGradient>
          <radialGradient id={`core-${gid}`} cx="50%" cy="35%" r="65%">
            <stop offset="0%" style={{ stopColor: "var(--qm-raised)", stopOpacity: 0.6 }} />
            <stop offset="100%" style={{ stopColor: "var(--qm-sunk)", stopOpacity: 0.4 }} />
          </radialGradient>
        </defs>

        {/* Inner frosted translucent glass core ring */}
        {showBeacon && (
          <g opacity={beaconOpacity}>
            <circle
              cx={c}
              cy={c}
              r={coreR}
              fill="none"
              strokeWidth="1.4"
              stroke={onDark ? "currentColor" : "var(--qm-ember)"}
              className="qm-beacon-pulse"
            />
          </g>
        )}
        <circle
          cx={c}
          cy={c}
          r={coreR}
          fill={`url(#core-${gid})`}
          strokeWidth="1"
          className={onDark ? "stroke-on-ember/25" : "stroke-line-strong/65"}
        />

        {/* Middle concentric SINR track & animated energy ring */}
        <path
          d={sinrFullArc}
          fill="none"
          strokeWidth="4.5"
          strokeLinecap="round"
          className={onDark ? "stroke-on-ember/14" : "stroke-line/70"}
        />
        <g opacity={sinr != null ? 1 : 0}>
          <path
            ref={sinrGlowRef}
            d={sinrFullArc}
            fill="none"
            stroke={`url(#sinr-${gid})`}
            strokeWidth="9"
            strokeLinecap="round"
            strokeDasharray={`${sinrLen} ${sinrLen}`}
            strokeDashoffset={initGeomRef.current.sinrOffset}
            opacity="0.16"
          />
          <path
            ref={sinrArcRef}
            d={sinrFullArc}
            fill="none"
            stroke={`url(#sinr-${gid})`}
            strokeWidth="4.5"
            strokeLinecap="round"
            strokeDasharray={`${sinrLen} ${sinrLen}`}
            strokeDashoffset={initGeomRef.current.sinrOffset}
          />
        </g>

        {/* Outer RSRP track & precision scale ticks */}
        <path
          d={outerFullArc}
          fill="none"
          strokeWidth="12"
          strokeLinecap="round"
          className={onDark ? "stroke-on-ember/15" : "stroke-line"}
        />
        {ticks}

        {/* Outer animated RSRP plasma arc, bloom & orb knob */}
        <g opacity={shown != null ? 1 : 0}>
          <path
            ref={rsrpGlowRef}
            d={outerFullArc}
            fill="none"
            stroke={`url(#dial-${gid})`}
            strokeWidth="20"
            strokeLinecap="round"
            strokeDasharray={`${outerLen} ${outerLen}`}
            strokeDashoffset={initGeomRef.current.rsrpOffset}
            opacity=".16"
          />
          <path
            ref={rsrpArcRef}
            d={outerFullArc}
            fill="none"
            stroke={`url(#dial-${gid})`}
            strokeWidth="12"
            strokeLinecap="round"
            strokeDasharray={`${outerLen} ${outerLen}`}
            strokeDashoffset={initGeomRef.current.rsrpOffset}
          />
          <circle
            ref={knobHaloRef}
            cx={initGeomRef.current.kx}
            cy={initGeomRef.current.ky}
            r="11.5"
            style={{ fill: "var(--qm-dial-b)" }}
            opacity=".22"
          />
          <circle
            ref={knobRef}
            cx={initGeomRef.current.kx}
            cy={initGeomRef.current.ky}
            r="7.8"
            style={{ fill: "var(--qm-surface)", stroke: "var(--qm-dial-b)" }}
            strokeWidth="3"
          />
        </g>

        {peakReticle}
      </svg>
      <div aria-hidden className="absolute inset-0 flex flex-col items-center justify-center pt-7 text-center pointer-events-none">
        <div className={cn("qm-display font-semibold leading-none", onDark ? "text-on-ember" : "text-ink")} style={{ fontSize: size * 0.215 }}>
          <RollingNumber value={shown} decimals={0} fallback="—" />
        </div>
        <div className={cn("mt-1.5 text-[11.5px] font-semibold tracking-wide", onDark ? "text-on-ember" : "text-muted")}>{unit}</div>
        {caption && <div className="mt-2">{caption}</div>}
      </div>
    </div>
  );
}

/** Back-compat compact gauge used by older pages. */
export function SignalGauge({ rsrp, sinr, rat }: { rsrp: number | null; sinr: number | null; rat?: string }) {
  const q = signalQuality(rsrp, sinr);
  return (
    <div className="flex flex-col items-center">
      <SignalDial value={rsrp} sinr={sinr} size={150} unit={rat ? `dBm · ${rat}` : "dBm"} />
      <Badge variant={q.badge} className="-mt-3" dot>
        {q.label}
      </Badge>
    </div>
  );
}

/* ───────────────────────── Overlays ───────────────────────── */

const FOCUSABLE_SELECTOR =
  'a[href], area[href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), button:not([disabled]), iframe, object, embed, [contenteditable="true"], [tabindex]:not([tabindex="-1"])';

const modalStack: string[] = [];

export function Modal({
  open,
  onClose,
  title,
  zIndexClass = "z-[60]",
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  zIndexClass?: string;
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
        'input:not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])'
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
    <div
      className={cn("qm-scrim fixed inset-0 flex items-end sm:items-center justify-center p-3 sm:p-4", zIndexClass)}
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        ref={dialogRef}
        tabIndex={-1}
        className="qm-card qm-dialog qm-sheet w-full max-w-md max-h-[90vh] overflow-y-auto px-6 pt-6 pb-[calc(1.25rem+env(safe-area-inset-bottom))] sm:p-6 shadow-[var(--qm-shadow-pop)] focus:outline-none"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-2">
          <h4 className="qm-display text-[1.25rem] font-semibold text-ink">{title}</h4>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="qm-touch inline-flex items-center justify-center rounded-full p-1.5 text-muted hover:text-ink hover:bg-sunk cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="mt-3 text-[13.5px] text-ink-2">{children}</div>
      </div>
    </div>
  );
  return typeof document !== "undefined" ? createPortal(dialog, document.body) : dialog;
}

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
        className="pointer-events-auto qm-card qm-dialog qm-rise pl-4 pr-2.5 py-3 flex items-start justify-between gap-3 text-[13px] shadow-[var(--qm-shadow-pop)]"
      >
        <span
          aria-hidden
          className={cn("mt-1.5 h-2 w-2 shrink-0 rounded-full", t.tone === "success" ? "bg-jade" : t.tone === "error" ? "bg-crimson" : "bg-ember")}
        />
        <div className="min-w-0 flex-1">
          <div className="font-semibold text-ink">
            <span className="qm-sr-only">{t.tone === "error" ? "Error: " : t.tone === "success" ? "Done: " : ""}</span>
            {t.title}
          </div>
          {t.description && <div className="text-[12px] text-ink-2 mt-0.5 break-words">{t.description}</div>}
        </div>
        <button
          type="button"
          onClick={() => dismiss(t.id)}
          aria-label="Dismiss notification"
          className="qm-touch inline-flex items-center justify-center rounded-full p-1 text-muted hover:text-ink hover:bg-sunk cursor-pointer shrink-0"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
    ));
  return (
    <div className="fixed bottom-[calc(4.75rem+env(safe-area-inset-bottom))] lg:bottom-5 right-0 lg:right-5 z-[95] max-w-sm w-full pointer-events-none px-4 lg:px-0">
      <div role="alert" aria-live="assertive" className="flex flex-col gap-2">
        {render(toasts.filter((t) => t.tone === "error"))}
      </div>
      <div role="status" aria-live="polite" className="mt-2 flex flex-col gap-2 empty:mt-0">
        {render(toasts.filter((t) => t.tone !== "error"))}
      </div>
    </div>
  );
}

/* ───────────────────────── Data states ───────────────────────── */

/** Inline "this did not load" state for a card or a whole view, with a retry. */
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
    <div role="alert" className={cn("flex flex-wrap items-center gap-3 rounded-2xl border border-crimson/35 bg-crimson-soft px-4 py-3 text-[13px] text-crimson-ink", className)}>
      <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden />
      <div className="min-w-0 flex-1">
        <div className="font-semibold">{title}</div>
        {detail && <div className="mt-0.5 text-[12px] break-words opacity-90">{detail}</div>}
      </div>
      {onRetry && (
        <Button variant="secondary" size="sm" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" aria-hidden /> Retry
        </Button>
      )}
    </div>
  );
}

/** Empty state: what is missing and, when there is one, what to do about it. */
export function EmptyState({ title, hint, action, className }: { title: string; hint?: React.ReactNode; action?: React.ReactNode; className?: string }) {
  return (
    <div className={cn("rounded-2xl border border-dashed border-line-strong px-4 py-6 text-center", className)}>
      <div className="text-[13.5px] font-semibold text-ink">{title}</div>
      {hint && <div className="mx-auto mt-1 max-w-md text-[12.5px] text-muted">{hint}</div>}
      {action && <div className="mt-3 flex justify-center">{action}</div>}
    </div>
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
    <label className={cn("block text-[12px] font-semibold text-ink-2", className)}>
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

/* ───────────────────────── Glossary ───────────────────────── */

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
      <button
        type="button"
        className="qm-term cursor-help text-inherit font-[inherit]"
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
          className="qm-card qm-dialog absolute left-0 top-full z-40 mt-1.5 block w-64 max-w-[80vw] p-3 text-left text-[12.5px] font-normal normal-case tracking-normal leading-snug text-ink-2 shadow-[var(--qm-shadow-pop)]"
        >
          <span className="block font-semibold text-ink">{entry.name}</span>
          <span className="mt-1 block">{entry.text}</span>
        </span>
      )}
    </span>
  );
}

/* ───────────────────────── Sparkline ───────────────────────── */

/** Tiny inline trend line. `color` is any CSS color, typically a token var like `var(--qm-jade)`. */
export function Sparkline({
  values,
  color = "var(--qm-ember)",
  height = 40,
  className,
  fill = true,
}: {
  values: Array<number | null | undefined>;
  color?: string;
  height?: number;
  className?: string;
  fill?: boolean;
}) {
  const gid = useId().replace(/:/g, "");
  const pts = values.map((v) => (v == null || !Number.isFinite(v) ? null : v));
  const nums = pts.filter((v): v is number => v != null);
  if (nums.length < 2) {
    return <div aria-hidden className={cn("rounded-lg bg-line/40", className)} style={{ height }} />;
  }
  const w = 200;
  const min = Math.min(...nums);
  const max = Math.max(...nums);
  const span = max - min || 1;
  const step = w / Math.max(1, pts.length - 1);
  let d = "";
  let first: [number, number] | null = null;
  let last: [number, number] | null = null;
  pts.forEach((v, i) => {
    if (v == null) return;
    const x = i * step;
    const y = height - 3 - ((v - min) / span) * (height - 6);
    d += `${d ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)} `;
    if (!first) first = [x, y];
    last = [x, y];
  });
  const f = first as [number, number] | null;
  const l = last as [number, number] | null;
  return (
    <svg aria-hidden focusable="false" viewBox={`0 0 ${w} ${height}`} preserveAspectRatio="none" className={cn("w-full overflow-visible", className)} style={{ height }}>
      <defs>
        <linearGradient id={`spk-${gid}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" style={{ stopColor: color, stopOpacity: 0.28 }} />
          <stop offset="100%" style={{ stopColor: color, stopOpacity: 0 }} />
        </linearGradient>
      </defs>
      {fill && f && l && <path d={`${d} L${l[0]} ${height} L${f[0]} ${height} Z`} fill={`url(#spk-${gid})`} />}
      <path d={d} fill="none" style={{ stroke: color }} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}
