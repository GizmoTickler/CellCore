import type React from "react";
import { cn } from "../../lib/utils";
import type { MpdnRule } from "../../types/cellcore";

export interface ArpMacEntry {
  hostname: string;
  ip: string;
  mac: string;
}

export interface NetworkLanResponse {
  lanIp?: {
    gatewayIp: string;
    poolStart: string;
    poolEnd: string;
    netmask: string;
  } | null;
  mpdnRules?: MpdnRule[];
  dhcpDnsRaw?: string;
  usbnetRaw?: string;
  arpClients?: ArpMacEntry[];
  ethLink?: {
    currentLimit: string;
    actualSpeed: string;
  };
  ttl?: {
    enabled: boolean;
    ttl: number;
    hl: number;
  };
  mtu?: {
    enabled: boolean;
    value: number;
  };
  dns?: {
    uciOption: string;
    custom?: string[] | null;
  };
  tailscale?: {
    installed: boolean;
    running: boolean;
    authenticated: boolean;
    loginUrl?: string | null;
    selfIp?: string | null;
    peers?: Array<{ hostName: string; ip: string; online: boolean; os: string }>;
  };
}

/** Busy tag of the in-flight mutation (null when idle) and the POST /api/v1/network/lan runner. */
export interface NetMutator {
  busy: string | null;
  mutate: (actionTag: string, payload: Record<string, unknown>, okMsg: string) => Promise<boolean>;
}

/** Dotted part of a netmask; the daemon may append an inferred " (/22)". */
export function netmaskDotted(mask: string | undefined): string {
  return (mask ?? "").trim().split(/\s+/)[0] ?? "";
}

export function netmaskBits(mask: string | undefined): number | null {
  if (!mask) return null;
  const octets = netmaskDotted(mask).split(".").map(Number);
  if (octets.length !== 4 || octets.some((n) => !Number.isFinite(n) || n < 0 || n > 255)) return null;
  return octets.reduce((sum, n) => sum + ((n >>> 0).toString(2).match(/1/g)?.length ?? 0), 0);
}

/** "/22 · 1,022 addresses" style summary for a dotted netmask. */
export function netmaskSummary(mask: string | undefined): string {
  const bits = netmaskBits(mask);
  if (bits == null) return mask || "—";
  const hosts = bits >= 31 ? 2 ** (32 - bits) : 2 ** (32 - bits) - 2;
  return `/${bits} · ${hosts.toLocaleString()} addresses`;
}

/** Split "16.64 GiB" into number and unit so the unit can sit smaller beside the value. */
export function splitUnit(s: string): [string, string] {
  const i = s.lastIndexOf(" ");
  return i > 0 ? [s.slice(0, i), s.slice(i + 1)] : [s, ""];
}

/**
 * What applying does and whether it survives a reboot, as one muted line under a block's actions.
 * Every settings block ends with one so the consequence is never a guess.
 */
export function ApplyNote({ effect, persist }: { effect: React.ReactNode; persist: React.ReactNode }) {
  return (
    <p className="mt-3 max-w-prose text-xs text-muted [overflow-wrap:anywhere]">
      {effect} {persist}
    </p>
  );
}

/** A row of shortcuts that fill the inputs beside them (they never apply anything). */
export function Presets({ label = "Quick fill", children }: { label?: string; children: React.ReactNode }) {
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2">
      <span className="text-xs text-muted">{label}</span>
      {children}
    </div>
  );
}

export function PresetChip({ active, onClick, children }: { active?: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={!!active}
      onClick={onClick}
      className={cn(
        "qm-touch inline-flex h-[30px] items-center justify-center rounded-[6px] border px-2.5 text-xs font-[550] whitespace-nowrap",
        active ? "border-ink-2 bg-fill text-ink" : "border-rule-strong text-ink-2 hover:bg-fill hover:text-ink"
      )}
    >
      {children}
    </button>
  );
}

/** The button row that ends a settings block. */
export function Actions({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn("mt-4 flex flex-wrap items-center gap-2 max-sm:[&>.qm-btn]:flex-1", className)}>{children}</div>;
}

/** A headline figure with its unit: the one big number of a section. */
export function BigFigure({ value, unit, size = "lg", className }: { value: React.ReactNode; unit?: React.ReactNode; size?: "md" | "lg"; className?: string }) {
  return (
    <div className={cn("qm-fig flex items-baseline gap-1.5 text-ink", size === "lg" ? "qm-fig-lg" : "qm-fig-md", className)}>
      <span className="min-w-0 truncate">{value}</span>
      {unit && <span className="qm-unit text-sm">{unit}</span>}
    </div>
  );
}

/**
 * One choice out of a few where each needs a sentence: a ruled list of radio rows. The current
 * choice carries the accent mark and an "In use" badge; picking another calls `onPick`.
 */
export function ChoiceList<T extends string>({
  ariaLabel,
  options,
  value,
  onPick,
  disabled,
}: {
  ariaLabel: string;
  options: ReadonlyArray<{ id: T; title: string; body: string }>;
  value: T;
  onPick: (id: T) => void;
  /** Options that cannot be picked right now. */
  disabled?: (id: T) => boolean;
}) {
  return (
    <div role="radiogroup" aria-label={ariaLabel} className="border-t border-rule">
      {options.map((o) => {
        const on = value === o.id;
        return (
          <button
            key={o.id}
            type="button"
            role="radio"
            aria-checked={on}
            disabled={!on && !!disabled?.(o.id)}
            onClick={() => !on && onPick(o.id)}
            className={cn("flex w-full items-start gap-3 border-b border-rule py-3 text-left disabled:opacity-55", !on && "enabled:hover:bg-fill/60")}
          >
            <span aria-hidden className={cn("mt-0.5 grid h-4 w-4 shrink-0 place-items-center rounded-full border-[1.5px]", on ? "border-accent" : "border-ctl")}>
              {on && <span className="h-2 w-2 rounded-full bg-accent" />}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block font-[550] text-ink">{o.title}</span>
              <span className="mt-0.5 block max-w-prose text-xs text-muted">{o.body}</span>
            </span>
            {on && (
              <span className="qm-badge" data-tone="info">
                In use
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
