import { cx } from "../lib/cx.ts";

export const APP_VERSION = typeof __APP_VERSION__ !== "undefined" ? __APP_VERSION__ : "";

/** The CellCore mark: a cell hexagon with three sector arcs. Decorative; the name is always beside it. */
export function BrandMark({ className }: { className?: string }) {
  return (
    <div
      aria-hidden
      className={cx(
        "relative flex h-9 w-9 shrink-0 items-center justify-center rounded-[0.8rem] qm-sun text-on-ember",
        className
      )}
    >
      <svg viewBox="0 0 24 24" className="h-[1.35rem] w-[1.35rem]" fill="none" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round">
        <polygon points="12,2.2 20.5,7.1 20.5,16.9 12,21.8 3.5,16.9 3.5,7.1" strokeWidth="1.9" />
        <path d="M12 12V3.2M12 12l7.6 4.4M12 12l-7.6 4.4" strokeWidth="1.25" opacity=".45" />
        <path d="M8.8 9.2a4.6 4.6 0 0 1 6.4 0" strokeWidth="1.75" opacity=".9" />
        <path d="M16.4 10.6a4.6 4.6 0 0 1-2.8 5.6" strokeWidth="1.75" opacity=".9" />
        <path d="M10.4 16.2a4.6 4.6 0 0 1-2.8-5.6" strokeWidth="1.75" opacity=".9" />
        <circle cx="12" cy="12" r="2.3" fill="currentColor" stroke="none" />
        <circle cx="12" cy="2.4" r="1.25" fill="currentColor" stroke="none" />
        <circle cx="19.6" cy="16.4" r="1.25" fill="currentColor" stroke="none" />
        <circle cx="4.4" cy="16.4" r="1.25" fill="currentColor" stroke="none" />
      </svg>
    </div>
  );
}

export function BrandLogo({ compact = false, subtitle }: { compact?: boolean; subtitle?: string }) {
  return (
    <div className="flex items-center gap-2.5 select-none min-w-0">
      <BrandMark />
      {!compact && (
        <div className="leading-tight min-w-0">
          <div className="flex items-baseline gap-1.5">
            <span className="qm-display text-[1.05rem] font-semibold text-ink">CellCore</span>
            {APP_VERSION && <span className="text-[10px] font-bold text-ember-ink qm-tabular">{APP_VERSION}</span>}
          </div>
          {subtitle && <div className="text-[11px] text-muted truncate max-w-[200px]">{subtitle}</div>}
        </div>
      )}
    </div>
  );
}
