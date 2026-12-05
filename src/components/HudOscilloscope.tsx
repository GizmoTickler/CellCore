import React, { useEffect, useRef } from "react";
import { useEffectiveMotion } from "../lib/motion";
import {
  MIN_FRAME_MS,
  alignStart,
  easeOutCubic,
  lerpInto,
  sanitizeSeries,
  seriesScale,
  transitionProgress,
} from "../lib/osc-transition.ts";
import { cn } from "../lib/utils";

export interface HudOscilloscopeProps {
  values: number[];
  color: string;
  height?: number;
  className?: string;
  label?: string;
}

interface Rgb {
  r: number;
  g: number;
  b: number;
}

const FALLBACK_RGB: Rgb = { r: 34, g: 211, b: 238 };

function resolveCssColor(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) return "#22d3ee";
  if (typeof window === "undefined" || typeof document === "undefined") return trimmed;
  const varMatch = /^var\(\s*(--[^,\s)]+)(?:\s*,\s*([^)]+))?\s*\)$/.exec(trimmed);
  if (varMatch) {
    const resolved = window
      .getComputedStyle(document.documentElement)
      .getPropertyValue(varMatch[1])
      .trim();
    if (resolved) return resolved;
    if (varMatch[2]) return varMatch[2].trim();
  }
  return trimmed;
}

function parseRgb(colorStr: string): Rgb {
  const s = colorStr.trim();
  if (s.startsWith("#")) {
    const hex = s.slice(1);
    if (hex.length === 3 || hex.length === 4) {
      const r = parseInt(hex[0] + hex[0], 16);
      const g = parseInt(hex[1] + hex[1], 16);
      const b = parseInt(hex[2] + hex[2], 16);
      if (Number.isFinite(r) && Number.isFinite(g) && Number.isFinite(b)) return { r, g, b };
    } else if (hex.length === 6 || hex.length === 8) {
      const r = parseInt(hex.slice(0, 2), 16);
      const g = parseInt(hex.slice(2, 4), 16);
      const b = parseInt(hex.slice(4, 6), 16);
      if (Number.isFinite(r) && Number.isFinite(g) && Number.isFinite(b)) return { r, g, b };
    }
  }
  const rgbMatch = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i.exec(s);
  if (rgbMatch) {
    return {
      r: Math.max(0, Math.min(255, Math.round(Number(rgbMatch[1])))),
      g: Math.max(0, Math.min(255, Math.round(Number(rgbMatch[2])))),
      b: Math.max(0, Math.min(255, Math.round(Number(rgbMatch[3])))),
    };
  }
  return FALLBACK_RGB;
}

function rgba(c: Rgb, a: number): string {
  return `rgba(${c.r}, ${c.g}, ${c.b}, ${a})`;
}

/**
 * Computes Fritsch-Carlson monotone cubic tangents so throughput waveforms
 * stay silky smooth without dipping below zero or overshooting bursts.
 */
interface CurveScratch {
  dx: Float64Array;
  slopes: Float64Array;
  m: Float64Array;
}

function ensureScratch(scratch: CurveScratch, n: number): void {
  if (scratch.m.length < n) {
    scratch.dx = new Float64Array(n);
    scratch.slopes = new Float64Array(n);
    scratch.m = new Float64Array(n);
  }
}

function traceMonotoneCurve(
  ctx: CanvasRenderingContext2D,
  xs: number[],
  ys: number[],
  n: number,
  scratch: CurveScratch,
): void {
  if (n === 0) return;
  ctx.moveTo(xs[0], ys[0]);
  if (n === 1) return;
  if (n === 2) {
    ctx.lineTo(xs[1], ys[1]);
    return;
  }

  ensureScratch(scratch, n);
  const { dx, slopes, m } = scratch;
  for (let i = 0; i < n - 1; i++) {
    const d = xs[i + 1] - xs[i] || 1;
    dx[i] = d;
    slopes[i] = (ys[i + 1] - ys[i]) / d;
  }

  m[0] = slopes[0];
  m[n - 1] = slopes[n - 2];
  for (let i = 1; i < n - 1; i++) {
    m[i] = slopes[i - 1] * slopes[i] <= 0 ? 0 : (slopes[i - 1] + slopes[i]) * 0.5;
  }

  for (let i = 0; i < n - 1; i++) {
    if (Math.abs(slopes[i]) < 1e-6) {
      m[i] = 0;
      m[i + 1] = 0;
    } else {
      const a = m[i] / slopes[i];
      const b = m[i + 1] / slopes[i];
      const s = a * a + b * b;
      if (s > 9) {
        const tau = 3 / Math.sqrt(s);
        m[i] = tau * a * slopes[i];
        m[i + 1] = tau * b * slopes[i];
      }
    }
  }

  for (let i = 0; i < n - 1; i++) {
    const h = dx[i] / 3;
    ctx.bezierCurveTo(
      xs[i] + h,
      ys[i] + m[i] * h,
      xs[i + 1] - h,
      ys[i + 1] - m[i + 1] * h,
      xs[i + 1],
      ys[i + 1],
    );
  }
}

/**
 * Throughput waveform. Draws only when something changed:
 * - a new sample starts one short eased transition (about 280 ms, capped near 30 fps), then the
 *   loop stops until the next sample;
 * - nothing is drawn while the tab is hidden or the canvas is scrolled out of view; the latest
 *   data is drawn once when it comes back;
 * - reduced motion draws each sample once with no transition.
 * The breathing halo at the leading edge is a DOM element animated on the compositor
 * (transform/opacity), not a canvas redraw.
 */
export const HudOscilloscope = React.memo(function HudOscilloscope({
  values,
  color,
  height = 46,
  className,
  label,
}: HudOscilloscopeProps) {
  const motion = useEffectiveMotion();
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const haloRef = useRef<HTMLSpanElement>(null);

  const stateRef = useRef<{
    from: number[];
    to: number[];
    display: number[];
    fromMax: number;
    toMax: number;
    displayMax: number;
    startedAt: number;
    width: number;
    height: number;
    dpr: number;
    strokeRgb: Rgb;
    gridColor: string;
    gradient: CanvasGradient | null;
    xs: number[];
    ys: number[];
    scratch: CurveScratch;
    motion: "full" | "balanced" | "reduced";
    rafId: number | null;
    lastDrawTime: number;
    visible: boolean;
    dirty: boolean;
  }>({
    from: [],
    to: [],
    display: [],
    fromMax: 1,
    toMax: 1,
    displayMax: 1,
    startedAt: 0,
    width: 0,
    height,
    dpr: 1,
    strokeRgb: FALLBACK_RGB,
    gridColor: "rgba(148, 198, 255, 0.14)",
    gradient: null,
    xs: [],
    ys: [],
    scratch: { dx: new Float64Array(0), slopes: new Float64Array(0), m: new Float64Array(0) },
    motion,
    rafId: null,
    lastDrawTime: 0,
    visible: true,
    dirty: false,
  });

  const requestRef = useRef<(animate: boolean) => void>(() => {});

  stateRef.current.motion = motion;
  stateRef.current.height = height;

  useEffect(() => {
    const wrap = wrapRef.current;
    const canvas = canvasRef.current;
    if (!wrap || !canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const s = stateRef.current;
    const nowMs = () => (typeof performance !== "undefined" ? performance.now() : Date.now());

    const refreshColors = () => {
      s.strokeRgb = parseRgb(resolveCssColor(color));
      s.gridColor = rgba(parseRgb(resolveCssColor("var(--qm-line)")), 0.35);
      s.gradient = null;
    };

    const resizeCanvas = () => {
      const rect = wrap.getBoundingClientRect();
      const w = Math.max(0, Math.round(rect.width));
      const h = Math.max(1, Math.round(rect.height || s.height));
      const dpr = Math.min(2, typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1);
      s.width = w;
      s.height = h;
      s.dpr = dpr;
      s.gradient = null;
      if (w > 0 && h > 0) {
        canvas.width = Math.round(w * dpr);
        canvas.height = Math.round(h * dpr);
      }
    };

    const draw = () => {
      const { width: w, height: h, dpr, display, displayMax, strokeRgb, gridColor } = s;
      if (w <= 0 || h <= 0) return;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      const padT = 6;
      const padB = 4;
      const padR = 7;
      const plotW = Math.max(1, w - padR);
      const plotH = Math.max(1, h - padT - padB);

      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      ctx.shadowBlur = 0;
      ctx.beginPath();
      const y1 = Math.round(padT + plotH * 0.33) + 0.5;
      const y2 = Math.round(padT + plotH * 0.67) + 0.5;
      ctx.moveTo(0, y1);
      ctx.lineTo(w, y1);
      ctx.moveTo(0, y2);
      ctx.lineTo(w, y2);
      ctx.stroke();

      const halo = haloRef.current;
      const n = display.length;
      if (n < 2) {
        if (halo) halo.style.opacity = "0";
        return;
      }

      const maxScale = Math.max(1e-4, displayMax);
      const stepX = plotW / (n - 1);
      const xs = s.xs;
      const ys = s.ys;
      if (xs.length < n) {
        xs.length = n;
        ys.length = n;
      }
      for (let i = 0; i < n; i++) {
        xs[i] = i * stepX;
        const norm = Math.max(0, Math.min(1, display[i] / maxScale));
        ys[i] = padT + (1 - norm) * plotH;
      }

      if (!s.gradient) {
        const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH + padB);
        grad.addColorStop(0, rgba(strokeRgb, 0.28));
        grad.addColorStop(0.75, rgba(strokeRgb, 0.06));
        grad.addColorStop(1, rgba(strokeRgb, 0));
        s.gradient = grad;
      }

      ctx.beginPath();
      traceMonotoneCurve(ctx, xs, ys, n, s.scratch);
      ctx.lineTo(xs[n - 1], h);
      ctx.lineTo(xs[0], h);
      ctx.closePath();
      ctx.fillStyle = s.gradient;
      ctx.fill();

      ctx.lineCap = "round";
      ctx.lineJoin = "round";
      // Glow as a wide, faint under-stroke: no canvas shadowBlur (CPU-rasterised every frame).
      ctx.beginPath();
      traceMonotoneCurve(ctx, xs, ys, n, s.scratch);
      ctx.strokeStyle = rgba(strokeRgb, 0.16);
      ctx.lineWidth = 6;
      ctx.stroke();
      ctx.strokeStyle = rgba(strokeRgb, 0.96);
      ctx.lineWidth = 2;
      ctx.stroke();

      const tipX = xs[n - 1];
      const tipY = ys[n - 1];
      ctx.beginPath();
      ctx.arc(tipX, tipY, 2.75, 0, Math.PI * 2);
      ctx.fillStyle = rgba(strokeRgb, 1);
      ctx.fill();
      ctx.beginPath();
      ctx.arc(tipX, tipY, 1.1, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(255, 255, 255, 0.9)";
      ctx.fill();

      if (halo) {
        halo.style.opacity = "1";
        halo.style.transform = `translate3d(${(tipX - 7).toFixed(1)}px, ${(tipY - 7).toFixed(1)}px, 0)`;
        halo.style.color = rgba(strokeRgb, 1);
      }
    };

    const cancelLoop = () => {
      if (s.rafId !== null) {
        window.cancelAnimationFrame(s.rafId);
        s.rafId = null;
      }
    };

    const settle = () => {
      s.display = s.to.slice();
      s.displayMax = s.toMax;
      s.startedAt = 0;
    };

    const tick = (now: number) => {
      s.rafId = null;
      if (document.hidden || !s.visible) {
        s.dirty = true;
        return;
      }
      if (s.lastDrawTime > 0 && now - s.lastDrawTime < MIN_FRAME_MS) {
        s.rafId = window.requestAnimationFrame(tick);
        return;
      }
      const t = transitionProgress(s.startedAt, now);
      if (t >= 1) {
        settle();
        s.lastDrawTime = 0;
        draw();
        return; // transition finished: the loop sleeps until the next sample
      }
      const k = easeOutCubic(t);
      lerpInto(s.display, s.from, s.to, k);
      s.displayMax = s.fromMax + (s.toMax - s.fromMax) * k;
      s.lastDrawTime = now;
      draw();
      s.rafId = window.requestAnimationFrame(tick);
    };

    /** Draw the current target; with `animate`, ease into it first. */
    const request = (animate: boolean) => {
      if (document.hidden || !s.visible) {
        cancelLoop();
        settle();
        s.dirty = true;
        return;
      }
      if (!animate || s.motion === "reduced") {
        cancelLoop();
        settle();
        s.dirty = false;
        draw();
        return;
      }
      s.dirty = false;
      s.startedAt = nowMs();
      if (s.rafId === null) s.rafId = window.requestAnimationFrame(tick);
    };

    const redrawIfDirty = () => {
      if (!document.hidden && s.visible && s.dirty) request(false);
    };

    requestRef.current = request;

    refreshColors();
    resizeCanvas();
    request(false);

    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(() => {
        resizeCanvas();
        request(false);
      });
      ro.observe(wrap);
    }

    let io: IntersectionObserver | null = null;
    if (typeof IntersectionObserver !== "undefined") {
      io = new IntersectionObserver((entries) => {
        const entry = entries[entries.length - 1];
        s.visible = entry ? entry.isIntersecting : true;
        if (!s.visible) cancelLoop();
        else redrawIfDirty();
      });
      io.observe(wrap);
    }

    let mo: MutationObserver | null = null;
    if (typeof MutationObserver !== "undefined") {
      mo = new MutationObserver(() => {
        refreshColors();
        request(false);
      });
      mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-skin", "class"] });
    }

    const onVisibilityChange = () => {
      if (document.hidden) cancelLoop();
      else redrawIfDirty();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);

    return () => {
      cancelLoop();
      ro?.disconnect();
      io?.disconnect();
      mo?.disconnect();
      document.removeEventListener("visibilitychange", onVisibilityChange);
      requestRef.current = () => {};
    };
  }, [color, height, motion]);

  // Each new sample (about 1 Hz) starts one bounded transition from what is on screen.
  useEffect(() => {
    const s = stateRef.current;
    const next = sanitizeSeries(values);
    const first = s.display.length === 0;
    s.from = alignStart(s.display, next);
    s.fromMax = s.displayMax;
    s.to = next;
    s.toMax = seriesScale(next);
    if (first) {
      s.display = next.slice();
      s.displayMax = s.toMax;
      s.fromMax = s.toMax;
    } else {
      s.display = s.from.slice();
    }
    requestRef.current(!first);
  }, [values]);

  return (
    <div ref={wrapRef} className={cn("relative w-full overflow-hidden", className)} style={{ height }}>
      <canvas
        ref={canvasRef}
        className="block h-full w-full"
        role="img"
        aria-label={label ?? "Live telemetry waveform"}
      />
      <span ref={haloRef} aria-hidden className="qm-osc-halo" style={{ opacity: 0 }} />
    </div>
  );
});
