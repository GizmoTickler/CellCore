import { createElement, useEffect, useRef, useState } from "react";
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

/* ───────── Kept for pages not yet restyled; remove with their last use (DESIGN-NOTES.md) ─────────
   The spring helpers ran a requestAnimationFrame loop per readout. The redesign has no per-frame
   animation: a value changes once per sample and the 240 ms CSS transition on the mark is the only
   movement. These stand-ins keep the old call sites compiling and apply the value directly. */

export interface SpringOptions {
  stiffness?: number;
  damping?: number;
  precision?: number;
  initial?: number;
}

/** Calls `apply` with the target whenever it changes. No animation loop. */
export function useSpringRef(target: number, apply: (value: number) => void, _options?: SpringOptions): void {
  const applyRef = useRef(apply);
  applyRef.current = apply;
  useEffect(() => {
    applyRef.current(target);
  }, [target]);
}

export interface RollingNumberProps {
  value: number | null | undefined;
  decimals?: number;
  prefix?: string;
  suffix?: string;
  fallback?: string;
  className?: string;
  stiffness?: number;
  damping?: number;
}

/** A plain formatted number. New code writes the figure directly (`qm-fig`). */
export function RollingNumber({ value, decimals = 0, prefix = "", suffix = "", fallback = "—", className }: RollingNumberProps) {
  const text = value == null || !Number.isFinite(value) ? fallback : `${prefix}${value.toFixed(decimals)}${suffix}`;
  return createElement("span", { className }, text);
}
