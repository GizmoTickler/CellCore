import { cx } from "../lib/cx.ts";

export const APP_VERSION = typeof __APP_VERSION__ !== "undefined" ? __APP_VERSION__ : "";

/** The CellCore mark: an antenna boresight. Decorative; the name is always beside it. */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg
      aria-hidden
      viewBox="0 0 24 24"
      className={cx("h-5 w-5 shrink-0 text-accent", className)}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
    >
      <circle cx="12" cy="12" r="7.25" />
      <circle cx="12" cy="12" r="2" fill="currentColor" stroke="none" />
      <path d="M12 2v4M12 18v4M2 12h4M18 12h4" />
    </svg>
  );
}

export function BrandLogo({ compact = false, subtitle }: { compact?: boolean; subtitle?: string }) {
  return (
    <div className="flex min-w-0 select-none items-center gap-2.5">
      <BrandMark />
      {!compact && (
        <div className="min-w-0 leading-tight">
          <span className="text-[14px] font-[650] tracking-[-0.01em] text-ink">CellCore</span>
          {subtitle && <div className="max-w-[200px] truncate text-2xs text-muted">{subtitle}</div>}
        </div>
      )}
    </div>
  );
}
