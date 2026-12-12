import { useEffect, useMemo, useRef, useState } from "react";
import { Crosshair, RotateCcw, Satellite, Smartphone, Sun, Vibrate, Volume2, VolumeX } from "lucide-react";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { controlAntennaAlign, getAntennaAlign } from "@/lib/api";
import { fmtSigned, NO_DATA } from "@/lib/format";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import type { AntennaAlignState } from "@/types/cellcore";
import { MimoOscilloscope } from "../rf/MimoOscilloscope";
import {
  AimAudioEngine,
  acquireScreenWakeLock,
  computeCompositeScore,
  triggerDirectionalHaptic,
  type AimAudioMode,
  type WakeLockHandle,
} from "./aim-audio";
import { AimPolarCompass, type AzimuthSample } from "./AimPolarCompass";
import { AimSightlineMap } from "./AimSightlineMap";

type CockpitView = "compass" | "sightline" | "scope";

function meanOf(arr: (number | null)[] | undefined): number | null {
  if (!arr) return null;
  const nums = arr.filter((v): v is number => v != null && Number.isFinite(v));
  if (nums.length === 0) return null;
  return nums.reduce((a, b) => a + b, 0) / nums.length;
}

export function RooftopAimCockpit({
  align,
  onResetPeaks,
  busyReset,
  onOpenGnss,
}: {
  align: AntennaAlignState | null;
  onResetPeaks: () => Promise<void>;
  busyReset: boolean;
  onOpenGnss?: () => void;
}) {
  const modem = useWsStore((s) => s.modem);
  const signalHistory = useWsStore((s) => s.signalHistory);
  const setAntennaAlign = useWsStore((s) => s.setAntennaAlign);

  const [view, setView] = useState<CockpitView>("compass");
  const [sunlight, setSunlight] = useState(false);
  const [audioMode, setAudioMode] = useState<AimAudioMode>("composite");
  const [audioArmed, setAudioArmed] = useState(false);
  const [haptics, setHaptics] = useState(true);
  const [wakeOn, setWakeOn] = useState(false);
  const [headingDeg, setHeadingDeg] = useState(0);
  const [samples, setSamples] = useState<AzimuthSample[]>([]);
  const [peakScore, setPeakScore] = useState(0);
  const [peakRsrp, setPeakRsrp] = useState<number | null>(null);
  const [peakSinr, setPeakSinr] = useState<number | null>(null);
  const [peakDeg, setPeakDeg] = useState<number | null>(null);
  const [marking, setMarking] = useState(false);

  const audioRef = useRef<AimAudioEngine | null>(null);
  const wakeRef = useRef<WakeLockHandle | null>(null);

  // Live 4-chain readings (prefer fast-RF align payload, fallback to modem snapshot)
  const rsrpChains = useMemo<(number | null)[]>(
    () => (align?.rsrp?.length ? align.rsrp : modem?.mimo?.rsrp ?? [null, null, null, null]),
    [align?.rsrp, modem?.mimo?.rsrp]
  );
  const sinrChains = useMemo<(number | null)[]>(
    () => (align?.sinr?.length ? align.sinr : modem?.mimo?.sinr ?? [null, null, null, null]),
    [align?.sinr, modem?.mimo?.sinr]
  );

  const curRsrp = meanOf(rsrpChains) ?? modem?.serving?.rsrp ?? null;
  const curSinr = meanOf(sinrChains) ?? modem?.serving?.sinr ?? null;
  const score = computeCompositeScore(curRsrp, curSinr);
  const taMeters =
    align?.taMeters ??
    modem?.timeAdvance?.activeMeters ??
    modem?.timeAdvance?.nr5gMeters ??
    modem?.timeAdvance?.lteMeters ??
    null;

  // Track peak-hold watermarks
  useEffect(() => {
    if (curRsrp != null && (peakRsrp == null || curRsrp > peakRsrp)) setPeakRsrp(curRsrp);
    if (curSinr != null && (peakSinr == null || curSinr > peakSinr)) setPeakSinr(curSinr);
    if (score > peakScore) {
      setPeakScore(score);
      setPeakDeg(headingDeg);
    }
  }, [curRsrp, curSinr, score, peakRsrp, peakSinr, peakScore, headingDeg]);

  // 21:1 Rooftop Sunlight High-Contrast toggle with unmount cleanup
  useEffect(() => {
    if (sunlight) {
      document.documentElement.dataset.sunlight = "1";
    } else {
      delete document.documentElement.dataset.sunlight;
    }
    return () => {
      delete document.documentElement.dataset.sunlight;
    };
  }, [sunlight]);

  // Device orientation compass listener (with graceful fallback)
  useEffect(() => {
    const onOrient = (ev: DeviceOrientationEvent) => {
      const webkit = (ev as DeviceOrientationEvent & { webkitCompassHeading?: number }).webkitCompassHeading;
      if (typeof webkit === "number" && Number.isFinite(webkit)) {
        setHeadingDeg(webkit);
      } else if (typeof ev.alpha === "number" && Number.isFinite(ev.alpha)) {
        setHeadingDeg((360 - ev.alpha) % 360);
      }
    };
    window.addEventListener("deviceorientation", onOrient);
    return () => window.removeEventListener("deviceorientation", onOrient);
  }, []);

  // Audio + Haptics loop on telemetry update
  useEffect(() => {
    if (!audioRef.current) audioRef.current = new AimAudioEngine();
    if (audioArmed && audioMode !== "mute") {
      audioRef.current.pulse(audioMode, curRsrp, curSinr);
    }
    if (haptics && score > 0) {
      triggerDirectionalHaptic(score, peakScore, true);
    }
  }, [audioArmed, audioMode, curRsrp, curSinr, haptics, score, peakScore, align?.updatedAtMs]);

  useEffect(() => {
    return () => {
      audioRef.current?.dispose();
      void wakeRef.current?.release();
    };
  }, []);

  async function toggleWakeLock() {
    if (wakeOn) {
      await wakeRef.current?.release();
      wakeRef.current = null;
      setWakeOn(false);
      return;
    }
    try {
      const handle = await acquireScreenWakeLock();
      wakeRef.current = handle;
      setWakeOn(handle.active);
      if (!handle.active) {
        useToastStore.getState().push("Wake Lock unavailable", "info", "Requires HTTPS on a supported mobile browser.");
      }
    } catch (e) {
      useToastStore.getState().push("Wake Lock failed", "error", e instanceof Error ? e.message : String(e));
    }
  }

  async function onMarkAzimuth() {
    setMarking(true);
    try {
      await controlAntennaAlign({ active: true, keepAwake: true, markAzimuthDeg: Math.round(headingDeg) });
      const fresh = await getAntennaAlign<{ align?: AntennaAlignState }>();
      if (fresh?.align) setAntennaAlign(fresh.align);
      const deg = (headingDeg + samples.length * 15) % 360;
      const sample: AzimuthSample = {
        id: `${Date.now()}-${samples.length}`,
        deg: headingDeg > 0 ? headingDeg : deg,
        score,
        rsrp: curRsrp,
        sinr: curSinr,
      };
      setSamples((prev) => [...prev.slice(-23), sample]);
      useToastStore.getState().push(`Marked ${Math.round(sample.deg)}° · Score ${score}`, "success");
    } catch (e) {
      useToastStore.getState().push("Azimuth mark failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setMarking(false);
    }
  }

  async function handleReset() {
    setPeakScore(0);
    setPeakRsrp(null);
    setPeakSinr(null);
    setPeakDeg(null);
    setSamples([]);
    await onResetPeaks();
  }

  const scoreTone = score >= 70 ? "good" : score >= 45 ? "accent" : "warn";

  return (
    <div className="og-card flex max-h-[calc(100dvh-204px)] flex-col gap-2 overflow-hidden p-2.5 md:max-h-none md:gap-4 md:overflow-visible md:p-5">
      {/* Row 1: Compact Rooftop Control Bar */}
      <div className="flex flex-wrap items-center justify-between gap-1.5">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setSunlight((v) => !v)}
            aria-pressed={sunlight}
            className={sunlight ? "og-btn og-btn-primary og-btn-sm" : "og-btn og-btn-sm"}
            title="21:1 Rooftop Sunlight High-Contrast Mode"
          >
            <Sun className="h-3.5 w-3.5" aria-hidden />
            <span className="hidden xs:inline">Sunlight</span>
          </button>

          <button
            type="button"
            onClick={() => setAudioArmed((v) => !v)}
            aria-pressed={audioArmed}
            className={audioArmed && audioMode !== "mute" ? "og-btn og-btn-primary og-btn-sm" : "og-btn og-btn-sm"}
            aria-label="Toggle aiming audio tone"
          >
            {audioArmed && audioMode !== "mute" ? <Volume2 className="h-3.5 w-3.5" aria-hidden /> : <VolumeX className="h-3.5 w-3.5" aria-hidden />}
          </button>

          <select
            aria-label="Audio tone mode"
            value={audioMode}
            onChange={(e) => {
              const next = e.target.value as AimAudioMode;
              setAudioMode(next);
              if (next !== "mute") setAudioArmed(true);
            }}
            className="og-input !min-h-[30px] !w-auto !px-2 !py-0.5 text-xs"
          >
            <option value="composite">Composite (SINR+RSRP)</option>
            <option value="sinr">SINR-Only</option>
            <option value="rsrp">RSRP-Only</option>
            <option value="mute">Mute</option>
          </select>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setHaptics((v) => !v)}
            aria-pressed={haptics}
            className={haptics ? "og-btn og-btn-primary og-btn-sm !px-2" : "og-btn og-btn-sm !px-2"}
            aria-label="Toggle directional haptics"
            title="Directional Haptics"
          >
            <Vibrate className="h-3.5 w-3.5" aria-hidden />
          </button>
          <button
            type="button"
            onClick={() => void toggleWakeLock()}
            aria-pressed={wakeOn}
            className={wakeOn ? "og-btn og-btn-primary og-btn-sm !px-2" : "og-btn og-btn-sm !px-2"}
            aria-label="Toggle Screen Wake Lock"
            title="Screen Wake Lock"
          >
            <Smartphone className="h-3.5 w-3.5" aria-hidden />
          </button>
          {onOpenGnss && (
            <button
              type="button"
              onClick={onOpenGnss}
              className="og-btn og-btn-sm !px-2 md:hidden"
              aria-label="Open Built-In GNSS Receiver"
              title="Built-In GNSS"
            >
              <Satellite className="h-3.5 w-3.5" aria-hidden />
            </button>
          )}
          <StatusPill tone={scoreTone} mono>
            {align?.servingBand || modem?.serving?.band || "—"} · PCI {align?.servingPci ?? modem?.serving?.pci ?? "—"}
          </StatusPill>
        </div>
      </div>

      {/* Row 2: Split Tabular Hero Readout (SINR + RSRP + Composite Score + Peak Hold) */}
      <div className="grid grid-cols-3 gap-2 rounded-xl border border-rule bg-raised/80 px-2.5 py-2 md:p-4">
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">SINR</div>
          <div className="tabular text-2xl font-bold leading-none text-ink md:text-4xl">
            {curSinr != null ? fmtSigned(curSinr, { decimals: 1 }) : NO_DATA}
            <span className="ml-0.5 text-xs font-normal text-muted">dB</span>
          </div>
          <div className="tabular mt-1 font-mono text-[10px] text-good-ink">
            Peak {peakSinr != null ? fmtSigned(peakSinr, { decimals: 1 }) : NO_DATA}
          </div>
        </div>

        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">RSRP</div>
          <div className="tabular text-2xl font-bold leading-none text-ink md:text-4xl">
            {curRsrp != null ? fmtSigned(curRsrp) : NO_DATA}
            <span className="ml-0.5 text-xs font-normal text-muted">dBm</span>
          </div>
          <div className="tabular mt-1 font-mono text-[10px] text-good-ink">
            Peak {peakRsrp != null ? fmtSigned(peakRsrp) : NO_DATA}
          </div>
        </div>

        <div className="text-right">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Aim Score</div>
          <div className="tabular text-2xl font-bold leading-none text-accent-ink md:text-4xl">
            {score}
            <span className="ml-0.5 text-xs font-normal text-muted">/100</span>
          </div>
          <div className="tabular mt-1 font-mono text-[10px] text-good-ink">Peak {peakScore}</div>
        </div>
      </div>

      {/* Row 3: Compact 4-Branch RX0..RX3 RSRP Bars */}
      <div className="grid grid-cols-4 gap-1.5">
        {[0, 1, 2, 3].map((i) => {
          const val = rsrpChains[i];
          const pct = val != null ? Math.max(4, Math.min(100, ((val + 125) / 55) * 100)) : 0;
          return (
            <div key={i} className="rounded-lg border border-rule bg-raised/70 px-2 py-1.5">
              <div className="flex items-center justify-between font-mono text-[10px]">
                <span className="text-muted">RX{i}</span>
                <span className="tabular font-semibold text-ink">{val != null ? fmtSigned(val) : NO_DATA}</span>
              </div>
              <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-fill">
                <div className="h-full rounded-full bg-accent" style={{ width: `${pct}%` }} />
              </div>
            </div>
          );
        })}
      </div>

      {/* Row 4: Above-the-Fold Segmented View Switcher */}
      <div className="grid grid-cols-3 gap-1 rounded-xl border border-rule bg-raised p-1">
        {(
          [
            ["compass", "Polar Compass"],
            ["sightline", "Sightline + TA"],
            ["scope", "4-Chain Scope"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setView(id)}
            className={
              view === id
                ? "rounded-lg bg-accent px-2 py-1 text-[11px] font-semibold text-on-accent"
                : "rounded-lg px-2 py-1 text-[11px] font-medium text-ink-2 hover:bg-fill"
            }
          >
            {label}
          </button>
        ))}
      </div>

      {/* Row 5: Active View Canvas */}
      <div className="min-h-0 flex-1 overflow-hidden">
        {view === "compass" && (
          <AimPolarCompass
            headingDeg={headingDeg}
            peakDeg={peakDeg}
            targetBearingDeg={null}
            samples={samples}
            compact
          />
        )}
        {view === "sightline" && <AimSightlineMap taMeters={taMeters} compact />}
        {view === "scope" && (
          <MimoOscilloscope
            rsrpHistory={signalHistory.rsrp}
            sinrHistory={signalHistory.sinr}
            liveMimo={modem?.mimo ?? null}
            height={148}
            compact
          />
        )}
      </div>

      {/* Row 6: Bottom Thumb Dock */}
      <div className="grid grid-cols-[1fr_auto] gap-2 pt-0.5">
        <button
          type="button"
          disabled={marking}
          onClick={() => void onMarkAzimuth()}
          className="og-btn og-btn-primary w-full justify-center"
        >
          <Crosshair className="h-4 w-4" aria-hidden />
          {marking ? "Marking…" : "Mark Azimuth Sample"}
        </button>
        <button
          type="button"
          disabled={busyReset}
          onClick={() => void handleReset()}
          className="og-btn"
          aria-label="Reset Peak Hold"
        >
          <RotateCcw className="h-4 w-4" aria-hidden />
          <span>Reset Peak</span>
        </button>
      </div>
    </div>
  );
}
