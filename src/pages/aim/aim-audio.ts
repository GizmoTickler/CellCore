/**
 * SINR-aware WebAudio aiming tone, directional haptics, and Screen Wake Lock helpers.
 */

export type AimAudioMode = "composite" | "sinr" | "rsrp" | "mute";

/** 0–100 Composite Aim Score that heavily weights SINR so multipath nulls drop score immediately. */
export function computeCompositeScore(rsrp: number | null, sinr: number | null): number {
  const rsrpNorm =
    rsrp != null && Number.isFinite(rsrp) ? Math.max(0, Math.min(1, (rsrp + 120) / 45)) : 0;
  const sinrNorm =
    sinr != null && Number.isFinite(sinr) ? Math.max(0, Math.min(1, (sinr + 5) / 35)) : 0;
  if (rsrp == null && sinr == null) return 0;
  if (sinr == null) return Math.round(rsrpNorm * 100);
  if (rsrp == null) return Math.round(sinrNorm * 100);
  // 65% SINR + 35% RSRP, with an extra multipath penalty when SINR < 5 dB
  const multipathPenalty = sinr < 5 ? Math.max(0.45, (sinr + 10) / 15) : 1;
  return Math.round(Math.max(0, Math.min(100, (sinrNorm * 0.65 + rsrpNorm * 0.35) * 100 * multipathPenalty)));
}

/** Normalized 0..1 pitch/cadence metric for the selected audio mode. */
export function aimMetricNormalized(
  mode: AimAudioMode,
  rsrp: number | null,
  sinr: number | null
): number {
  if (mode === "mute") return 0;
  if (mode === "rsrp") {
    return rsrp != null && Number.isFinite(rsrp) ? Math.max(0, Math.min(1, (rsrp + 120) / 45)) : 0;
  }
  if (mode === "sinr") {
    return sinr != null && Number.isFinite(sinr) ? Math.max(0, Math.min(1, (sinr + 5) / 35)) : 0;
  }
  return computeCompositeScore(rsrp, sinr) / 100;
}

export class AimAudioEngine {
  private ctx: AudioContext | null = null;
  private lastPulseAt = 0;
  private lastSinr: number | null = null;

  private ensureContext(): AudioContext | null {
    if (typeof window === "undefined") return null;
    const AudioCtor = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtor) return null;
    if (!this.ctx) {
      this.ctx = new AudioCtor();
    }
    // iPhones also have an "interrupted" state, after a call or another app.
    if (this.ctx.state !== "running" && this.ctx.state !== "closed") {
      void this.ctx.resume().catch(() => {
        /* browser autoplay policy until user gesture */
      });
    }
    return this.ctx;
  }

  /**
   * Call this directly in a tap: browsers, iPhones above all, let a page make sound only from
   * there. The playback session is what makes it audible with the iPhone's mute switch on.
   */
  public unlock(): void {
    const session = (navigator as { audioSession?: { type: string } }).audioSession;
    if (session) session.type = "playback";
    const ctx = this.ensureContext();
    if (!ctx) return;
    const src = ctx.createBufferSource();
    src.buffer = ctx.createBuffer(1, 1, 22050);
    src.connect(ctx.destination);
    src.start(0);
  }

  /**
   * Emits a short gated tone pulse whose pitch and cadence respond to signal quality.
   * In `composite` mode, a sudden SINR drop (>1.5 dB) immediately drops pitch even if RSRP rises.
   */
  public pulse(mode: AimAudioMode, rsrp: number | null, sinr: number | null): void {
    if (mode === "mute") return;
    const norm = aimMetricNormalized(mode, rsrp, sinr);
    const now = performance.now();
    // Cadence tightens from 900ms (weak) down to 220ms (peak)
    const intervalMs = 900 - norm * 680;
    if (now - this.lastPulseAt < intervalMs) return;
    this.lastPulseAt = now;

    const ctx = this.ensureContext();
    if (!ctx || ctx.state !== "running") return;

    const sinrDrop =
      mode === "composite" && sinr != null && this.lastSinr != null && sinr < this.lastSinr - 1.5;
    this.lastSinr = sinr;

    const baseHz = 260 + norm * 880;
    const freqHz = sinrDrop ? Math.max(210, baseHz * 0.72) : baseHz;

    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = sinrDrop ? "sawtooth" : "sine";
    osc.frequency.setValueAtTime(freqHz, ctx.currentTime);

    const t0 = ctx.currentTime;
    gain.gain.setValueAtTime(0.0001, t0);
    gain.gain.exponentialRampToValueAtTime(0.14, t0 + 0.015);
    gain.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.11);

    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(t0);
    osc.stop(t0 + 0.12);
  }

  public dispose(): void {
    const session = (navigator as { audioSession?: { type: string } }).audioSession;
    if (session) session.type = "auto";
    if (this.ctx) {
      void this.ctx.close().catch(() => {
        /* ignore close race */
      });
      this.ctx = null;
    }
  }
}

let lastHapticAt = 0;

/**
 * Directional haptic pulse cadence tightening as the current score approaches or exceeds peak.
 */
export function triggerDirectionalHaptic(score: number, peakScore: number, enabled: boolean): void {
  if (!enabled || typeof navigator === "undefined" || typeof navigator.vibrate !== "function") return;
  // Browsers refuse to vibrate, with a console error, until the page has been tapped.
  if (navigator.userActivation && !navigator.userActivation.hasBeenActive) return;
  const now = performance.now();
  const ratio = peakScore > 0 ? Math.min(1, score / peakScore) : score / 100;
  const intervalMs = 1100 - ratio * 820;
  if (now - lastHapticAt < intervalMs) return;
  lastHapticAt = now;

  if (score >= peakScore && score >= 50) {
    navigator.vibrate([22, 35, 22]);
  } else if (ratio >= 0.85) {
    navigator.vibrate(18);
  } else {
    navigator.vibrate(10);
  }
}

export interface WakeLockHandle {
  active: boolean;
  release: () => Promise<void>;
}

type WakeSentinel = { released: boolean; release: () => Promise<void> };

/**
 * Keep the screen on for hands-free aiming. The browser drops the lock whenever the page is
 * hidden (another app, a call), so it is taken again each time the page comes back.
 */
export async function acquireScreenWakeLock(): Promise<WakeLockHandle> {
  const nav = (typeof navigator === "undefined" ? {} : navigator) as {
    wakeLock?: { request: (type: "screen") => Promise<WakeSentinel> };
  };
  const api = nav.wakeLock;
  if (!api) return { active: false, release: async () => {} };
  let sentinel = await api.request("screen");
  let wanted = true;
  const onVisible = () => {
    if (!wanted || document.visibilityState !== "visible" || !sentinel.released) return;
    void api.request("screen").then(
      (s) => {
        if (wanted) sentinel = s;
        else void s.release();
      },
      () => {} // hidden again in the meantime; the next return tries again
    );
  };
  document.addEventListener("visibilitychange", onVisible);
  return {
    active: true,
    release: async () => {
      wanted = false;
      document.removeEventListener("visibilitychange", onVisible);
      if (!sentinel.released) await sentinel.release();
    },
  };
}
