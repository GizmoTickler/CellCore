import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, ChevronUp } from "lucide-react";
import { Button, Callout, Cols, PageHeader, SegmentedTabs, Skeleton } from "../../components/ui";
import { triggerHaptic } from "../../lib/haptics";
import { useThemeStore } from "../../stores/theme-store";
import { holdTelemetry, useWsStore } from "../../stores/ws-store";
import { copyToClipboard } from "../../lib/utils";
import type { AntennaAlignState } from "../../types/cellcore";
import { AimActionBar, AimActionButtons, AimSettings } from "./aim/AimActions";
import { AimAntennas, AimLink } from "./aim/AimAntennas";
import { AimPositions } from "./aim/AimPositions";
import { AimBlock, AimHero, AimScale, type AimReading } from "./aim/AimReadout";
import { AimTrace } from "./aim/AimTrace";
import { JackMapper } from "./aim/JackMapper";
import {
  AUDIO_VOL_KEY,
  CHAINS,
  JACK_SLOTS,
  changeOver10s,
  computeAimScore,
  labelSortRank,
  loadBookmarks,
  loadSavedVolume,
  saveBookmarks,
  speakText,
  useAimHistory,
  useIsDesktop,
  type AlignBookmark,
  type AudioMode,
  type FocusTarget,
  type Labels,
  type Vec,
} from "./aim/model";

const TowerFinderCard = lazy(() => import("../../components/TowerFinderCard").then((m) => ({ default: m.TowerFinderCard })));

/**
 * Antenna Aim. This file is the controller: what is being aimed, the sound, the wake lock, the
 * jack detection, handover watch and the marked positions. What is drawn lives in ./aim/.
 */
export function AlignView({
  active,
  samples,
  rsrp,
  sinr,
  rsrq,
  peakRsrp,
  peakSinr,
  summary,
  align,
  resetSeq,
  keepAwake,
  onToggleKeepAwake,
  busy,
  onResetPeaks,
  onResetChainPeak,
  antennaLabels,
  onSaveAntennaLabels,
}: {
  active: boolean;
  samples: number;
  rsrp: Vec;
  sinr: Vec;
  rsrq: Vec;
  peakRsrp: Vec;
  peakSinr: Vec;
  summary: { meanCur: number | null; meanPeak: number | null; meanSinr: number | null; peakMeanSinr?: number | null; score: number };
  align?: AntennaAlignState | null;
  resetSeq: number;
  keepAwake: boolean;
  onToggleKeepAwake: (next: boolean) => void;
  busy: string | null;
  onResetPeaks: () => void;
  onResetChainPeak?: (chainIdx: number) => void;
  antennaLabels?: string[];
  onSaveAntennaLabels?: (labels: Labels) => void;
}) {
  const [focus, setFocus] = useState<FocusTarget>("all");
  const history = useAimHistory();
  // Best aim scores this session. Kept in a ref and raised while rendering (a maximum, so doing it
  // twice changes nothing): a state update per sample would re-render the view once more per frame.
  const bestScoresRef = useRef<{ mean: number; chains: [number, number, number, number] }>({ mean: 0, chains: [0, 0, 0, 0] });

  const [audioMode, setAudioMode] = useState<AudioMode>("off");
  const [volume, setVolume] = useState<number>(loadSavedVolume);
  const [wakeEnabled, setWakeEnabled] = useState(false);
  const [wakeActive, setWakeActive] = useState(false);
  const wakeSupported =
    typeof navigator !== "undefined" &&
    "wakeLock" in navigator &&
    (typeof window === "undefined" || window.isSecureContext);
  // Vibration follows the console-wide preference (off unless the owner turned it on).
  const [haptics, setHaptics] = useState(() => useThemeStore.getState().haptics);
  const [showOutdoorTools, setShowOutdoorTools] = useState(false);

  // Port identification & label editor state
  const [mapperOpen, setMapperOpen] = useState(false);
  const [draftLabels, setDraftLabels] = useState<Labels>(["", "", "", ""]);
  const [detectStep, setDetectStep] = useState<number | null>(null); // 0..3 jack slot
  const [detectAssigned, setDetectAssigned] = useState<(number | null)[]>([null, null, null, null]); // slot -> chainIdx
  const [detectBaseline, setDetectBaseline] = useState<(number | null)[]>([null, null, null, null]);
  const [detectLastMsg, setDetectLastMsg] = useState<string>("");
  const detectHitStreakRef = useRef<{ chain: number; count: number }>({ chain: -1, count: 0 });

  const [bookmarkLabel, setBookmarkLabel] = useState("");
  const [bookmarks, setBookmarks] = useState<AlignBookmark[]>(loadBookmarks);
  const [copiedBookmarks, setCopiedBookmarks] = useState(false);
  const [handover, setHandover] = useState<{ from: string; to: string } | null>(null);
  // The sound to return to when the bar's sound button turns it back on.
  const lastSoundRef = useRef<AudioMode>("tone");

  const audioCtxRef = useRef<AudioContext | null>(null);
  const masterBusRef = useRef<DynamicsCompressorNode | null>(null);
  const oscMainRef = useRef<OscillatorNode | null>(null);
  const oscHarmRef = useRef<OscillatorNode | null>(null);
  const toneGainRef = useRef<GainNode | null>(null);
  const wakeLockRef = useRef<{ release: () => Promise<void> } | null>(null);
  const lastSampleKeyRef = useRef<string>("");
  const prevFocusPeakRef = useRef<number | null>(null);
  const baseCellRef = useRef<{ pci: number | null; band: string } | null>(null);
  const lastObservedCellRef = useRef<{ pci: number | null; band: string } | null>(null);

  // Voice synthesis throttling refs
  const lastSpokenAtRef = useRef<number>(0);
  const lastSpokenValRef = useRef<number | null>(null);

  const normLabels: Labels = useMemo(
    () => [
      antennaLabels?.[0]?.trim() ?? "",
      antennaLabels?.[1]?.trim() ?? "",
      antennaLabels?.[2]?.trim() ?? "",
      antennaLabels?.[3]?.trim() ?? "",
    ],
    [antennaLabels]
  );

  useEffect(() => {
    if (!mapperOpen) {
      setDraftLabels(normLabels);
    }
  }, [normLabels, mapperOpen]);

  // Display order of CHAINS: follow physical jack order when labels specify Jack 1..4 / Far Left..Far Right
  const orderedChains = useMemo(() => {
    const hasCustomOrder = normLabels.some((l) => l.length > 0);
    if (!hasCustomOrder) return [...CHAINS];
    return [...CHAINS].sort(
      (a, b) => labelSortRank(normLabels[a.idx], a.idx) - labelSortRank(normLabels[b.idx], b.idx)
    );
  }, [normLabels]);

  // Resolved active signal metrics for current FocusTarget ("all" vs solo chain 0..3)
  const focusCur = focus === "all" ? summary.meanCur : (rsrp[focus] ?? null);
  const focusPeak = focus === "all" ? summary.meanPeak : (peakRsrp[focus] ?? null);
  const focusSinr = focus === "all" ? summary.meanSinr : (sinr[focus] ?? null);
  const focusScore = focus === "all" ? summary.score : computeAimScore(focusCur, focusSinr);
  {
    const best = bestScoresRef.current;
    if (summary.meanCur != null) best.mean = Math.max(best.mean, summary.score);
    for (const c of CHAINS) best.chains[c.idx] = Math.max(best.chains[c.idx], computeAimScore(rsrp[c.idx] ?? null, sinr[c.idx] ?? null));
  }
  const focusBest = focus === "all" ? bestScoresRef.current.mean : bestScoresRef.current.chains[focus];
  const focusRsrq = useMemo(() => {
    if (focus !== "all") return rsrq[focus] ?? null;
    const live = rsrq.filter((v): v is number => v != null);
    return live.length > 0 ? Math.round((live.reduce((a, b) => a + b, 0) / live.length) * 10) / 10 : null;
  }, [focus, rsrq]);
  const focusTrace = history.trace(focus);
  const focusTitle = focus === "all" ? "All antennas" : normLabels[focus] ? `${normLabels[focus]} (${CHAINS[focus].id})` : CHAINS[focus].id;

  const liveFocusRef = useRef({
    focus,
    cur: focusCur,
    peak: focusPeak,
    sinr: focusSinr,
    score: focusScore,
    spread: align?.rsrpSpread ?? null,
    label: focus === "all" ? "All 4" : CHAINS[focus].id,
    volume,
  });
  liveFocusRef.current = {
    focus,
    cur: focusCur,
    peak: focusPeak,
    sinr: focusSinr,
    score: focusScore,
    spread: align?.rsrpSpread ?? null,
    label: focus === "all" ? "All 4" : CHAINS[focus].id,
    volume,
  };

  // Auto-enable 4x4 RX keep-awake only when user explicitly enters RX2/RX3 (never fights clicking OFF)
  const selectFocus = useCallback(
    (next: FocusTarget) => {
      setFocus(next);
      if ((next === 2 || next === 3) && !keepAwake) {
        onToggleKeepAwake(true);
      }
    },
    [keepAwake, onToggleKeepAwake]
  );

  const stopToneNodes = useCallback(() => {
    for (const ref of [oscMainRef, oscHarmRef]) {
      try {
        ref.current?.stop();
        ref.current?.disconnect();
      } catch {
        // ignore
      }
      ref.current = null;
    }
    try {
      toneGainRef.current?.disconnect();
    } catch {
      // ignore
    }
    toneGainRef.current = null;
  }, []);

  /** Create/unlock AudioContext + master compressor inside a user gesture so laptop speakers always wake. */
  const ensureAudioGraph = useCallback((): { ctx: AudioContext; bus: AudioNode } | null => {
    const Ctor =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!Ctor) return null;
    if (!audioCtxRef.current || audioCtxRef.current.state === "closed") {
      const ctx = new Ctor();
      const comp = ctx.createDynamicsCompressor();
      comp.threshold.setValueAtTime(-14, ctx.currentTime);
      comp.knee.setValueAtTime(12, ctx.currentTime);
      comp.ratio.setValueAtTime(4, ctx.currentTime);
      comp.attack.setValueAtTime(0.003, ctx.currentTime);
      comp.release.setValueAtTime(0.15, ctx.currentTime);
      comp.connect(ctx.destination);
      audioCtxRef.current = ctx;
      masterBusRef.current = comp;
    }
    const ctx = audioCtxRef.current;
    const bus = masterBusRef.current ?? ctx.destination;
    if (ctx.state === "suspended") {
      void ctx.resume().catch(() => {});
    }
    return { ctx, bus };
  }, []);

  /** Audible confirmation/peak chime routed through master compressor (waits for ctx.resume if needed). */
  const playChime = useCallback(
    (kind: "confirm" | "peak" | "handover", force = false) => {
      if (!force && audioMode === "off") return;
      const graph = ensureAudioGraph();
      if (!graph) return;
      const { ctx, bus } = graph;
      const fire = () => {
        const now = ctx.currentTime + 0.01;
        const notes =
          kind === "peak"
            ? [659.25, 880, 1174.66]
            : kind === "confirm"
              ? [587.33, 880]
              : [622.25, 415.3];
        const peakGain = 0.28 * liveFocusRef.current.volume;
        notes.forEach((f, idx) => {
          const t0 = now + idx * 0.085;
          const osc = ctx.createOscillator();
          const g = ctx.createGain();
          osc.type = kind === "handover" ? "sawtooth" : "triangle";
          osc.frequency.setValueAtTime(f, t0);
          g.gain.setValueAtTime(0.001, t0);
          g.gain.linearRampToValueAtTime(peakGain, t0 + 0.012);
          g.gain.exponentialRampToValueAtTime(0.001, t0 + 0.14);
          osc.connect(g);
          g.connect(bus);
          osc.start(t0);
          osc.stop(t0 + 0.15);
        });
      };
      if (ctx.state === "suspended") {
        void ctx.resume().then(fire).catch(() => {});
      } else {
        fire();
      }
    },
    [audioMode, ensureAudioGraph]
  );

  /** Map RSRP around a tight 20 dB window anchored near peak so every 1 dB move gives an obvious pitch step. */
  const computePitchHz = useCallback((cur: number | null, peak: number | null): number => {
    const v = cur ?? -105;
    const anchorHi = peak != null ? peak + 2 : -82;
    const anchorLo = anchorHi - 22;
    const norm = Math.max(0, Math.min(1, (v - anchorLo) / (anchorHi - anchorLo)));
    // Exponential musical pitch from 310 Hz to 1420 Hz (audible on small laptop speakers)
    return 310 * Math.pow(1420 / 310, norm);
  }, []);

  // Manage Tone & Geiger audio generators
  useEffect(() => {
    stopToneNodes();
    if (audioMode !== "tone" && audioMode !== "geiger") {
      if (audioMode === "off" && typeof window !== "undefined" && "speechSynthesis" in window) {
        try {
          window.speechSynthesis.cancel();
        } catch {
          // ignore
        }
      }
      return;
    }
    const graph = ensureAudioGraph();
    if (!graph) return;
    const { ctx, bus } = graph;

    if (audioMode === "tone") {
      const startTone = () => {
        if (oscMainRef.current) return;
        const osc1 = ctx.createOscillator();
        const osc2 = ctx.createOscillator();
        const harmGain = ctx.createGain();
        const mainGain = ctx.createGain();
        osc1.type = "triangle";
        osc2.type = "sine";
        const hz = computePitchHz(liveFocusRef.current.cur, liveFocusRef.current.peak);
        osc1.frequency.setValueAtTime(hz, ctx.currentTime);
        osc2.frequency.setValueAtTime(hz * 2, ctx.currentTime);
        harmGain.gain.setValueAtTime(0.35, ctx.currentTime);
        mainGain.gain.setValueAtTime(0.2 * liveFocusRef.current.volume, ctx.currentTime);

        osc1.connect(mainGain);
        osc2.connect(harmGain);
        harmGain.connect(mainGain);
        mainGain.connect(bus);
        osc1.start();
        osc2.start();
        oscMainRef.current = osc1;
        oscHarmRef.current = osc2;
        toneGainRef.current = mainGain;
      };
      if (ctx.state === "suspended") {
        void ctx.resume().then(startTone).catch(() => {});
      } else {
        startTone();
      }
      return () => stopToneNodes();
    }

    // Geiger mode: crisp dual-oscillator percussive ticks whose tempo tracks proximity to peak + score
    let timer = 0;
    const schedule = () => {
      const { cur, peak, score, volume: vol } = liveFocusRef.current;
      const gapFromPeak = cur != null && peak != null ? Math.max(0, peak - cur) : 8;
      // Fast 95 ms chatter at peak, slowing to ~580 ms when >10 dB below peak
      const closeness = Math.max(0, Math.min(1, 1 - gapFromPeak / 12)) * 0.65 + (score / 100) * 0.35;
      const periodMs = Math.max(90, Math.round(600 - closeness * 505));

      const emitTick = () => {
        const now = ctx.currentTime;
        const osc = ctx.createOscillator();
        const g = ctx.createGain();
        osc.type = "triangle";
        const f0 = 660 + Math.round(closeness * 920);
        osc.frequency.setValueAtTime(f0 * 1.25, now);
        osc.frequency.exponentialRampToValueAtTime(f0, now + 0.04);
        g.gain.setValueAtTime(0.001, now);
        g.gain.linearRampToValueAtTime(0.32 * vol, now + 0.005);
        g.gain.exponentialRampToValueAtTime(0.001, now + 0.048);
        osc.connect(g);
        g.connect(bus);
        osc.start(now);
        osc.stop(now + 0.052);
      };

      if (ctx.state === "suspended") {
        void ctx.resume().then(emitTick).catch(() => {});
      } else if (ctx.state === "running") {
        emitTick();
      }
      timer = window.setTimeout(schedule, periodMs);
    };
    schedule();
    return () => {
      window.clearTimeout(timer);
      stopToneNodes();
    };
  }, [audioMode, computePitchHz, ensureAudioGraph, stopToneNodes]);

  // Smoothly update Tone frequency & volume whenever signal or focus changes
  useEffect(() => {
    if (audioMode !== "tone" || !oscMainRef.current || !audioCtxRef.current) return;
    const now = audioCtxRef.current.currentTime;
    const hz = computePitchHz(focusCur, focusPeak);
    oscMainRef.current.frequency.setTargetAtTime(hz, now, 0.06);
    oscHarmRef.current?.frequency.setTargetAtTime(hz * 2, now, 0.06);
    toneGainRef.current?.gain.setTargetAtTime(0.2 * volume, now, 0.05);
  }, [audioMode, computePitchHz, focusCur, focusPeak, volume]);

  useEffect(() => {
    return () => {
      stopToneNodes();
      if (typeof window !== "undefined" && "speechSynthesis" in window) {
        try {
          window.speechSynthesis.cancel();
        } catch {
          // ignore
        }
      }
      void audioCtxRef.current?.close().catch(() => {});
    };
  }, [stopToneNodes]);

  // Screen Wake Lock while aiming
  useEffect(() => {
    if (!wakeEnabled) {
      setWakeActive(false);
      void wakeLockRef.current?.release().catch(() => {});
      wakeLockRef.current = null;
      return;
    }
    let alive = true;
    const nav = navigator as Navigator & { wakeLock?: { request: (t: "screen") => Promise<{ release: () => Promise<void> }> } };
    const req = async () => {
      try {
        if (!nav.wakeLock) return;
        const lock = await nav.wakeLock.request("screen");
        if (!alive) {
          void lock.release().catch(() => {});
          return;
        }
        wakeLockRef.current = lock;
        setWakeActive(true);
      } catch {
        if (alive) setWakeActive(false);
      }
    };
    void req();
    const onVis = () => {
      if (document.visibilityState === "visible" && wakeEnabled) void req();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      alive = false;
      document.removeEventListener("visibilitychange", onVis);
      setWakeActive(false);
      void wakeLockRef.current?.release().catch(() => {});
      wakeLockRef.current = null;
    };
  }, [wakeEnabled]);

  // Spoken or tone guidance is used with the phone in a pocket or the screen off: keep the
  // telemetry stream open in the background while it is on. With audio off a hidden tab pauses.
  useEffect(() => {
    if (audioMode === "off") return;
    return holdTelemetry();
  }, [audioMode]);

  // Reset all traces & peaks when Reset All Peaks clicked
  useEffect(() => {
    if (resetSeq === 0) return;
    history.clear();
    bestScoresRef.current = { mean: 0, chains: [0, 0, 0, 0] };
    setHandover(null);
    prevFocusPeakRef.current = null;
    lastSpokenValRef.current = null;
    baseCellRef.current =
      align?.servingPci != null || align?.servingBand
        ? { pci: align?.servingPci ?? null, band: align?.servingBand ?? "" }
        : null;
    lastObservedCellRef.current = baseCellRef.current;
  }, [resetSeq]); // eslint-disable-line react-hooks/exhaustive-deps

  // Reset peak tracker when user switches between antennas
  useEffect(() => {
    prevFocusPeakRef.current = focusPeak;
    lastSpokenValRef.current = null;
  }, [focus]); // eslint-disable-line react-hooks/exhaustive-deps

  // WebSocket-driven trace updates, Voice readout, Peak chime & Port Auto-Detect
  useEffect(() => {
    const sampleKey = `${align?.updatedAtMs ?? 0}:${align?.samples ?? samples}:${rsrp.join(",")}`;
    if (sampleKey === lastSampleKeyRef.current) return;
    lastSampleKeyRef.current = sampleKey;

    // The fast stream records itself as frames arrive; without it, record what the page was given.
    if (!align) history.push(Date.now(), rsrp);

    // Peak detector for currently focused target
    const isNewPeak =
      focusPeak != null && prevFocusPeakRef.current != null && focusPeak > prevFocusPeakRef.current;
    if (isNewPeak) {
      if (audioMode === "voice") {
        speakText(`Minus ${Math.abs(Math.round(focusPeak))}, new peak`, volume);
        lastSpokenAtRef.current = Date.now();
        lastSpokenValRef.current = Math.round(focusPeak);
        if (haptics && typeof navigator.vibrate === "function") {
          navigator.vibrate(30);
        }
      } else if (audioMode === "tone" || audioMode === "geiger") {
        playChime("peak");
        if (haptics && typeof navigator.vibrate === "function") {
          navigator.vibrate(30);
        }
      } else {
        // The view's own audio is off: a short vibration marks the peak instead.
        if (haptics) triggerHaptic(10);
      }
    }
    prevFocusPeakRef.current = focusPeak;

    // Hands-free Voice readout every ~2.3s on >=1 dB move, or ~5.5s steady keepalive
    if (audioMode === "voice" && !isNewPeak && focusCur != null && detectStep == null) {
      const nowMs = Date.now();
      const rounded = Math.round(focusCur);
      const prevVal = lastSpokenValRef.current;
      const diff = prevVal != null ? rounded - prevVal : 99;
      const elapsed = nowMs - lastSpokenAtRef.current;
      if ((Math.abs(diff) >= 1 && elapsed >= 2200) || elapsed >= 5500) {
        let phrase = `Minus ${Math.abs(rounded)}`;
        if (prevVal != null && diff >= 1) phrase += `, up ${diff}`;
        else if (prevVal != null && diff <= -1) phrase += `, down ${Math.abs(diff)}`;
        else if (focusPeak != null && rounded >= Math.round(focusPeak) - 1) phrase += `, at peak`;
        speakText(phrase, volume);
        lastSpokenAtRef.current = nowMs;
        lastSpokenValRef.current = rounded;
      }
    }

    // Guided Port Auto-Detect: watch for an unassigned chain moving >= 4.5 dB relative to others
    if (detectStep != null && detectStep >= 0 && detectStep < 4) {
      if (detectBaseline.every((b) => b == null) && rsrp.some((v) => v != null)) {
        setDetectBaseline([rsrp[0] ?? null, rsrp[1] ?? null, rsrp[2] ?? null, rsrp[3] ?? null]);
      } else {
        const usedChains = new Set(detectAssigned.filter((x): x is number => x != null));
        const diffs: Array<{ ch: number; delta: number }> = [];
        for (let ch = 0; ch < 4; ch++) {
          if (usedChains.has(ch)) continue;
          const base = detectBaseline[ch];
          const cur = rsrp[ch];
          if (base != null && cur != null) {
            diffs.push({ ch, delta: Math.abs(cur - base) });
          } else if (base != null && cur == null) {
            // Antenna completely unscrewed (dropped to None)
            diffs.push({ ch, delta: 25 });
          } else if (base == null && cur != null) {
            // Antenna screwed onto previously empty jack
            diffs.push({ ch, delta: 25 });
          }
        }
        if (diffs.length > 0) {
          diffs.sort((a, b) => b.delta - a.delta);
          const top = diffs[0];
          const runnerUp = diffs[1]?.delta ?? 0;
          if (top.delta >= 4.5 && top.delta - runnerUp >= 3.0) {
            if (detectHitStreakRef.current.chain === top.ch) {
              detectHitStreakRef.current.count += 1;
            } else {
              detectHitStreakRef.current = { chain: top.ch, count: 1 };
            }
            if (detectHitStreakRef.current.count >= 2) {
              const slotTitle = JACK_SLOTS[detectStep].title;
              const nextAssigned = [...detectAssigned];
              nextAssigned[detectStep] = top.ch;
              const nextLabels: Labels = [...draftLabels] as Labels;
              nextLabels[top.ch] = slotTitle;

              // If 3 jacks are assigned, the 4th remaining jack maps deterministically to the last chain!
              const assignedCount = nextAssigned.filter((x) => x != null).length;
              if (assignedCount === 3) {
                const lastSlot = nextAssigned.findIndex((x) => x == null);
                const allUsed = new Set(nextAssigned.filter((x): x is number => x != null));
                const lastCh = [0, 1, 2, 3].find((c) => !allUsed.has(c)) ?? null;
                if (lastSlot >= 0 && lastCh != null) {
                  nextAssigned[lastSlot] = lastCh;
                  nextLabels[lastCh] = JACK_SLOTS[lastSlot].title;
                }
                setDetectAssigned(nextAssigned);
                setDraftLabels(nextLabels);
                setDetectStep(null);
                setDetectLastMsg(`All four jacks identified. ${slotTitle} is RX${top.ch}; the last one was filled in.`);
                playChime("peak", true);
                speakText(`${slotTitle} is R X ${top.ch}. All four ports mapped!`, volume);
                onSaveAntennaLabels?.(nextLabels);
              } else {
                const nextStep = detectStep + 1;
                setDetectAssigned(nextAssigned);
                setDraftLabels(nextLabels);
                setDetectStep(nextStep);
                setDetectBaseline([rsrp[0] ?? null, rsrp[1] ?? null, rsrp[2] ?? null, rsrp[3] ?? null]);
                detectHitStreakRef.current = { chain: -1, count: 0 };
                setDetectLastMsg(`${slotTitle} is RX${top.ch}. Now cover or loosen ${JACK_SLOTS[nextStep].title}.`);
                playChime("confirm", true);
                speakText(`R X ${top.ch}. Next, touch ${JACK_SLOTS[nextStep].title}`, volume);
              }
            }
          }
        }
      }
    }

    // Serving cell handover check: chime only on cell transitions, never every 400 ms
    const curPci = align?.servingPci ?? null;
    const curBand = align?.servingBand ?? "";
    if (curPci != null || curBand) {
      if (!baseCellRef.current) {
        baseCellRef.current = { pci: curPci, band: curBand };
        lastObservedCellRef.current = { pci: curPci, band: curBand };
      } else {
        const prevObs = lastObservedCellRef.current;
        const transitioned = !prevObs || prevObs.pci !== curPci || prevObs.band !== curBand;
        lastObservedCellRef.current = { pci: curPci, band: curBand };
        if (transitioned && (baseCellRef.current.pci !== curPci || baseCellRef.current.band !== curBand)) {
          setHandover({
            from: `${baseCellRef.current.band || "?"} PCI ${baseCellRef.current.pci ?? "?"}`,
            to: `${curBand || "?"} PCI ${curPci ?? "?"}`,
          });
          playChime("handover");
        }
      }
    }
  }, [
    align?.updatedAtMs,
    align?.samples,
    align?.servingPci,
    align?.servingBand,
    samples,
    rsrp,
    sinr,
    summary.meanCur,
    summary.score,
    focusCur,
    focusPeak,
    audioMode,
    volume,
    playChime,
    haptics,
    detectStep,
    detectBaseline,
    detectAssigned,
    draftLabels,
    onSaveAntennaLabels,
  ]);

  const selectAudioMode = useCallback(
    (next: AudioMode) => {
      setAudioMode(next);
      if (next === "off") {
        if (typeof window !== "undefined" && "speechSynthesis" in window) {
          try {
            window.speechSynthesis.cancel();
          } catch {
            // ignore
          }
        }
        return;
      }
      lastSoundRef.current = next;
      ensureAudioGraph();
      if (next === "voice") {
        const curTxt = focusCur != null ? `minus ${Math.abs(Math.round(focusCur))}` : "waiting for signal";
        speakText(`Voice readout on. ${focus === "all" ? "All four" : CHAINS[focus].id}, ${curTxt}`, volume);
        lastSpokenAtRef.current = Date.now();
      } else {
        playChime("confirm", true);
      }
    },
    [ensureAudioGraph, focus, focusCur, playChime, volume]
  );

  const cycleVolume = () => {
    const next = volume < 0.5 ? 0.75 : volume < 0.9 ? 1.0 : 0.4;
    setVolume(next);
    try {
      window.localStorage.setItem(AUDIO_VOL_KEY, String(next));
    } catch {
      // ignore
    }
    if (audioMode === "voice") {
      speakText(`Volume ${Math.round(next * 100)} percent`, next);
    } else {
      playChime("confirm", true);
    }
  };

  // Tapping the focused antenna returns to all four. Reads the focus from a ref so the callback
  // identity does not change with every selection (the meters are memoised on it).
  const focusRef = useRef<FocusTarget>(focus);
  focusRef.current = focus;
  const toggleChain = useCallback(
    (idx: number) => selectFocus(focusRef.current === idx ? "all" : (idx as FocusTarget)),
    [selectFocus]
  );

  const stepFocus = useCallback(
    (dir: 1 | -1) => {
      const seq: FocusTarget[] = ["all", ...orderedChains.map((c) => c.idx)];
      const curPos = seq.indexOf(focus);
      const nextPos = (curPos + dir + seq.length) % seq.length;
      const nextTarget = seq[nextPos];
      selectFocus(nextTarget);
      if (audioMode === "voice") {
        const name = nextTarget === "all" ? "All four antennas" : `${CHAINS[nextTarget].id} ${normLabels[nextTarget]}`;
        speakText(name, volume);
      }
    },
    [audioMode, focus, normLabels, orderedChains, selectFocus, volume]
  );

  const handleResetActivePeak = useCallback(() => {
    if (focus === "all" || !onResetChainPeak) {
      onResetPeaks();
    } else {
      onResetChainPeak(focus);
      history.restartChain(focus);
      bestScoresRef.current.chains[focus] = computeAimScore(rsrp[focus] ?? null, sinr[focus] ?? null);
      prevFocusPeakRef.current = rsrp[focus] ?? null;
    }
  }, [focus, history, onResetChainPeak, onResetPeaks, rsrp, sinr]);

  // Laptop keyboard shortcuts (0 = All, 1-4 = ordered antennas, N = Next, R = Reset Peak, M = Audio)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (document.querySelector('[role="dialog"]')) return;
      const tag = (e.target as HTMLElement | null)?.tagName?.toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select" || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "0") {
        selectFocus("all");
      } else if (e.key >= "1" && e.key <= "4") {
        const ch = orderedChains[Number(e.key) - 1];
        if (ch) selectFocus(ch.idx);
      } else if (e.key === "n" || e.key === "N") {
        stepFocus(1);
      } else if (e.key === "r" || e.key === "R") {
        handleResetActivePeak();
      } else if (e.key === "m" || e.key === "M") {
        const order: AudioMode[] = ["off", "voice", "tone", "geiger"];
        selectAudioMode(order[(order.indexOf(audioMode) + 1) % order.length]);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [audioMode, handleResetActivePeak, orderedChains, selectAudioMode, selectFocus, stepFocus]);

  const startAutoDetect = () => {
    ensureAudioGraph();
    if (!keepAwake) onToggleKeepAwake(true);
    setMapperOpen(true);
    setDetectAssigned([null, null, null, null]);
    setDetectBaseline([rsrp[0] ?? null, rsrp[1] ?? null, rsrp[2] ?? null, rsrp[3] ?? null]);
    detectHitStreakRef.current = { chain: -1, count: 0 };
    setDetectStep(0);
    setDetectLastMsg(`Step 1 of 4. Cover with your hand, or loosen, ${JACK_SLOTS[0].title}.`);
    playChime("confirm", true);
    speakText(`Touch or loosen ${JACK_SLOTS[0].title}`, volume);
  };

  const applyPresetLabels = (preset: Labels) => {
    setDraftLabels(preset);
    setDetectStep(null);
    setDetectLastMsg("Preset names applied.");
    onSaveAntennaLabels?.(preset);
  };

  const addBookmark = () => {
    const defaultName =
      focus === "all"
        ? `${bookmarks.length + 1} · All antennas`
        : `${bookmarks.length + 1} · ${CHAINS[focus].id}`;
    const label = bookmarkLabel.trim() || defaultName;
    const entry: AlignBookmark = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      label,
      meanRsrp: focusCur,
      peakMeanRsrp: focusPeak,
      meanSinr: focusSinr,
      spread: align?.rsrpSpread ?? null,
      pci: align?.servingPci ?? null,
      band: align?.servingBand ?? "",
      beam: align?.ssbBeamId ?? null,
      ts: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
    };
    const next = [entry, ...bookmarks].slice(0, 25);
    setBookmarks(next);
    saveBookmarks(next);
    setBookmarkLabel("");
  };

  const removeBookmark = (id: string) => {
    const next = bookmarks.filter((b) => b.id !== id);
    setBookmarks(next);
    saveBookmarks(next);
  };

  const clearBookmarks = () => {
    setBookmarks([]);
    saveBookmarks([]);
  };

  const copyBookmarksTable = () => {
    const header = "Label\tRSRP\tPeak\tSINR\tSpread\tCell\tBeam\tTime";
    const rows = bookmarks.map(
      (b) =>
        `${b.label}\t${b.meanRsrp ?? "—"}\t${b.peakMeanRsrp ?? "—"}\t${b.meanSinr ?? "—"}\t${b.spread ?? "—"}\t${b.band || "?"} PCI ${b.pci ?? "?"}\t${b.beam ?? "—"}\t${b.ts}`
    );
    void copyToClipboard([header, ...rows].join("\n")).then((ok) => {
      if (!ok) return;
      setCopiedBookmarks(true);
      window.setTimeout(() => setCopiedBookmarks(false), 1800);
    });
  };

  const bestBookmarkId = useMemo(() => {
    let bestId: string | null = null;
    let bestVal = -Infinity;
    for (const b of bookmarks) {
      if (b.meanRsrp != null && b.meanRsrp > bestVal) {
        bestVal = b.meanRsrp;
        bestId = b.id;
      }
    }
    return bestId;
  }, [bookmarks]);


  const stale = useWsStore((s) => s.stale);
  const isDesktop = useIsDesktop();
  const change10 = changeOver10s(focusTrace);
  const activeChains = align?.activeChains ?? rsrp.filter((v) => v != null).length;
  const reading: AimReading = {
    target: focusTitle,
    rsrp: focusCur,
    sinr: focusSinr,
    rsrq: focusRsrq,
    peak: focusPeak,
    change: change10,
    samples: align?.samples ?? samples,
    sampleKey: `${align?.updatedAtMs ?? 0}:${align?.samples ?? samples}`,
    active,
    stale,
  };

  const closeMapper = () => {
    setMapperOpen(false);
    setDetectStep(null);
  };

  const testSound = () => {
    if (audioMode === "voice") {
      speakText(`${focus === "all" ? "All four" : CHAINS[focus].id}, ${focusCur != null ? `minus ${Math.abs(Math.round(focusCur))} d B m` : "ready"}`, volume);
    } else {
      playChime("confirm", true);
    }
  };

  const actions = {
    audioMode,
    onToggleSound: () => selectAudioMode(audioMode === "off" ? lastSoundRef.current : "off"),
    onMark: addBookmark,
    canMark: focusCur != null,
    markCount: bookmarks.length,
    onResetPeak: handleResetActivePeak,
    resetLabel: focus === "all" ? "Reset best" : `Reset ${CHAINS[focus].id} best`,
    resetting: busy === "align-reset",
  };

  const targetPicker = (
    <SegmentedTabs
      ariaLabel="What to aim"
      stretch
      className={isDesktop ? undefined : "w-full"}
      value={String(focus)}
      onChange={(id) => selectFocus(id === "all" ? "all" : (Number(id) as FocusTarget))}
      options={[{ id: "all", label: "All" }, ...orderedChains.map((c) => ({ id: String(c.idx), label: c.id }))]}
    />
  );

  const handoverNote = handover && (
    <Callout
      tone="warn"
      role="alert"
      className={isDesktop ? "mt-4" : "mt-4"}
      title="The modem moved to a different cell"
      action={
        <Button
          size="sm"
          onClick={() => {
            baseCellRef.current = { pci: align?.servingPci ?? null, band: align?.servingBand ?? "" };
            setHandover(null);
            onResetPeaks();
          }}
        >
          Reset best
        </Button>
      }
    >
      From <span className="qm-fig">{handover.from}</span> to <span className="qm-fig">{handover.to}</span>. The best reading was taken on the old cell and may not
      apply to this one.{" "}
      <Button
        variant="link"
        onClick={() => {
          baseCellRef.current = { pci: align?.servingPci ?? null, band: align?.servingBand ?? "" };
          lastObservedCellRef.current = baseCellRef.current;
          setHandover(null);
        }}
      >
        Keep it
      </Button>
    </Callout>
  );

  const trace = <AimTrace points={focusTrace} peak={focusPeak} title={focusTitle} height={isDesktop ? 180 : 140} />;

  const antennas = (
    <AimAntennas
      chains={orderedChains}
      labels={normLabels}
      rsrp={rsrp}
      sinr={sinr}
      rsrq={rsrq}
      peakRsrp={peakRsrp}
      peakSinr={peakSinr}
      focus={focus}
      align={align}
      activeChains={activeChains}
      onSelect={toggleChain}
      onIdentify={() => setMapperOpen(true)}
    />
  );

  const positions = (
    <AimPositions
      bookmarks={bookmarks}
      bestId={bestBookmarkId}
      label={bookmarkLabel}
      onLabel={setBookmarkLabel}
      onAdd={addBookmark}
      canAdd={focusCur != null}
      onRemove={removeBookmark}
      onClear={clearBookmarks}
      onCopy={copyBookmarksTable}
      copied={copiedBookmarks}
      showAdd={isDesktop}
    />
  );

  const link = <AimLink align={align} score={focusCur == null ? null : focusScore} bestScore={focusBest} />;

  const settings = (
    <AimSettings
      audioMode={audioMode}
      onAudioMode={selectAudioMode}
      volume={volume}
      onCycleVolume={cycleVolume}
      onTestSound={testSound}
      wakeSupported={wakeSupported}
      wakeEnabled={wakeEnabled}
      wakeActive={wakeActive}
      onWake={(next) => wakeSupported && setWakeEnabled(next)}
      keepAwake={keepAwake}
      onKeepAwake={onToggleKeepAwake}
      keepAwakeBusy={busy === "align-awake"}
      haptics={haptics}
      onHaptics={setHaptics}
    />
  );

  const tower = (
    <section className="qm-section" aria-labelledby="aim-tower">
      <div className="qm-sec-h !mb-0">
        <h2 className="qm-eyebrow" id="aim-tower">
          Tower direction
        </h2>
        <span className="text-xs text-muted max-sm:hidden">Compass bearing to the tower, a sweep log and a sightline map</span>
        <div className="qm-meta">
          <Button variant="ghost" size="sm" aria-expanded={showOutdoorTools} aria-controls="aim-tower-body" onClick={() => setShowOutdoorTools((v) => !v)}>
            {showOutdoorTools ? "Hide" : "Show"}
            {showOutdoorTools ? <ChevronUp className="h-3.5 w-3.5" aria-hidden /> : <ChevronDown className="h-3.5 w-3.5" aria-hidden />}
          </Button>
        </div>
      </div>
      <div id="aim-tower-body" className={showOutdoorTools ? "mt-4" : undefined}>
        {showOutdoorTools && (
          <Suspense fallback={<Skeleton className="h-64" />}>
            <TowerFinderCard meanRsrp={summary.meanCur} meanSinr={summary.meanSinr} haptics={haptics} />
          </Suspense>
        )}
      </div>
    </section>
  );

  const mapper = (
    <JackMapper
      open={mapperOpen}
      onClose={closeMapper}
      rsrp={rsrp}
      draft={draftLabels}
      onDraft={setDraftLabels}
      detectStep={detectStep}
      detectMsg={detectLastMsg}
      onStartDetect={startAutoDetect}
      onStopDetect={() => setDetectStep(null)}
      onRebaseline={() => setDetectBaseline([rsrp[0] ?? null, rsrp[1] ?? null, rsrp[2] ?? null, rsrp[3] ?? null])}
      onPreset={applyPresetLabels}
      onSave={() => {
        onSaveAntennaLabels?.(draftLabels);
        closeMapper();
      }}
      saving={busy === "align-labels"}
    />
  );

  if (isDesktop) {
    return (
      <>
        <PageHeader section="/cellular" sub="align" />
        {handoverNote}
        <Cols>
          <div>
            <AimHero r={reading} />
            <div className="mt-6 flex flex-wrap items-center gap-3 border-t border-rule pt-5">
              <span className="text-xs font-[550] text-ink-2">Aim</span>
              {targetPicker}
              <span className="text-xs text-muted">One antenna alone reads its own level, not the average.</span>
            </div>
            <div className="mt-5 flex flex-wrap items-center gap-2">
              <AimActionButtons {...actions} />
            </div>
            <div className="mt-6 border-t border-rule pt-5">{trace}</div>
          </div>
          <div>
            {antennas}
            <div className="mt-6 border-t border-rule pt-5">{positions}</div>
          </div>
        </Cols>
        <Cols>
          {link}
          {settings}
        </Cols>
        {tower}
        {mapper}
      </>
    );
  }

  // Phone: the reading first, large; everything to press is below it or in the bar under the thumb.
  return (
    <div className="pb-[68px]">
      <PageHeader section="/cellular" sub="align" hint="" />
      <AimBlock r={reading} />
      <AimScale rsrp={focusCur} peak={focusPeak} />
      <div className="mt-3">{targetPicker}</div>
      {handoverNote}
      <div className="qm-section mt-5">{trace}</div>
      <div className="qm-section">{antennas}</div>
      <div className="qm-section">{positions}</div>
      <div className="qm-section">{link}</div>
      <div className="qm-section">{settings}</div>
      {tower}
      <AimActionBar {...actions} />
      {mapper}
    </div>
  );
}
