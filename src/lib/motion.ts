import { useEffect, useState } from "react";
import { useThemeStore, type MotionQuality } from "../stores/theme-store";

const REDUCED_MOTION_QUERY = "(prefers-reduced-motion: reduce)";

function prefersOsReducedMotion(): boolean {
  return typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia(REDUCED_MOTION_QUERY).matches;
}

/** The motion setting in effect, outside React. The OS "reduce motion" setting always wins. */
export function resolveEffectiveMotion(): MotionQuality {
  return prefersOsReducedMotion() ? "reduced" : useThemeStore.getState().motionQuality;
}

/** The motion setting in effect: the saved preference, overridden by the OS "reduce motion" setting. */
export function useEffectiveMotion(): MotionQuality {
  const pref = useThemeStore((s) => s.motionQuality);
  const [osReduced, setOsReduced] = useState<boolean>(prefersOsReducedMotion);
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia(REDUCED_MOTION_QUERY);
    setOsReduced(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setOsReduced(e.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);
  return osReduced ? "reduced" : pref;
}
