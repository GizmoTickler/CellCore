import { useThemeStore } from "../stores/theme-store";

/** A short vibration on devices that support it, when the operator turned haptics on. */
export function triggerHaptic(ms: number | number[] = 8): void {
  try {
    if (!useThemeStore.getState().haptics) return;
    if (typeof navigator !== "undefined" && typeof navigator.vibrate === "function") navigator.vibrate(ms);
  } catch {
    // unsupported
  }
}
