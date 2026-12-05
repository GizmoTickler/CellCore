import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below for non-secure or restricted contexts
  }
  try {
    const el = document.createElement("textarea");
    el.value = text;
    el.setAttribute("readonly", "");
    el.style.position = "fixed";
    el.style.opacity = "0";
    document.body.appendChild(el);
    el.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(el);
    return ok;
  } catch {
    return false;
  }
}

export function maskSecretId(value: string | null | undefined, keepTail = 4): string {
  if (!value) return "—";
  const clean = value.trim();
  if (clean.length <= keepTail) return "•".repeat(clean.length);
  return `${"•".repeat(Math.min(clean.length - keepTail, 11))}${clean.slice(-keepTail)}`;
}

// Formatting and signal grading live in their own pure modules; re-exported here so pages keep one import.
export { formatAgo, formatBinaryBytes, formatBitrate, formatBytes, formatClock, formatDate, formatDateTime, formatDayKey, formatDuration, formatLinkSpeed, formatMbps, formatPercent, formatPlan, formatTemp, formatWhen, NO_DATA, splitUnit, withUnit } from "./format.ts";
export { signalColorClass, signalPercent } from "./signal.ts";
