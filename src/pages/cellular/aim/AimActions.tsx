import React from "react";
import { Volume2, VolumeX } from "lucide-react";
import { Button, SegmentedTabs, Switch } from "../../../components/ui";
import { cn } from "../../../lib/utils";
import type { AudioMode } from "./model";

const SOUND_MODES: Array<{ id: AudioMode; label: string; hint: string }> = [
  { id: "off", label: "Off", hint: "No sound." },
  { id: "voice", label: "Voice", hint: "Reads the level aloud every few seconds and when it changes." },
  { id: "tone", label: "Tone", hint: "A steady tone that rises in pitch as the signal improves." },
  { id: "geiger", label: "Clicks", hint: "Clicks that speed up as you approach the best reading." },
];

export interface AimActionProps {
  audioMode: AudioMode;
  /** Sound on or off from the action bar: on restores the last mode used (Tone by default). */
  onToggleSound: () => void;
  onMark: () => void;
  canMark: boolean;
  markCount: number;
  onResetPeak: () => void;
  resetLabel: string;
  resetting: boolean;
}

/** The three things done while holding the antenna: sound, mark this spot, reset the best. */
export function AimActionButtons({ audioMode, onToggleSound, onMark, canMark, markCount, onResetPeak, resetLabel, resetting, bar = false }: AimActionProps & { bar?: boolean }) {
  const on = audioMode !== "off";
  return (
    <>
      <Button size="lg" aria-pressed={on} onClick={onToggleSound} className={cn(on && "bg-fill", bar && "px-3")} title="Sound guidance on or off (key M cycles the kind)">
        {on ? <Volume2 className="h-4 w-4" aria-hidden /> : <VolumeX className="h-4 w-4" aria-hidden />}
        Sound
      </Button>
      <Button size="lg" variant="primary" onClick={onMark} disabled={!canMark} className={bar ? "min-w-0 flex-1" : "min-w-[240px]"}>
        Mark position
        {markCount > 0 && <span className="qm-fig rounded-[3px] border border-current px-1.5 text-2xs leading-[16px]">{markCount}</span>}
      </Button>
      <Button size="lg" onClick={onResetPeak} disabled={resetting} className={cn(bar && "px-3")} title="Forget the best reading and start again (key R)">
        {bar ? "Reset best" : resetLabel}
      </Button>
    </>
  );
}

/** Phone: the action bar, fixed above the tab bar so it is under the thumb whatever is scrolled. */
export function AimActionBar(props: AimActionProps) {
  return (
    <div
      className="fixed inset-x-0 z-20 flex items-center gap-2 border-t border-rule-strong bg-paper px-4 py-2"
      style={{ bottom: "calc(var(--qm-tabbar-h) + env(safe-area-inset-bottom))" }}
      role="toolbar"
      aria-label="Aim actions"
    >
      <AimActionButtons {...props} bar />
    </div>
  );
}

/** Sound, screen and radio settings for aiming. */
export const AimSettings = React.memo(function AimSettings({
  audioMode,
  onAudioMode,
  volume,
  onCycleVolume,
  onTestSound,
  wakeSupported,
  wakeEnabled,
  wakeActive,
  onWake,
  keepAwake,
  onKeepAwake,
  keepAwakeBusy,
  haptics,
  onHaptics,
}: {
  audioMode: AudioMode;
  onAudioMode: (m: AudioMode) => void;
  volume: number;
  onCycleVolume: () => void;
  onTestSound: () => void;
  wakeSupported: boolean;
  wakeEnabled: boolean;
  wakeActive: boolean;
  onWake: (next: boolean) => void;
  keepAwake: boolean;
  onKeepAwake: (next: boolean) => void;
  keepAwakeBusy: boolean;
  haptics: boolean;
  onHaptics: (next: boolean) => void;
}) {
  return (
    <section aria-labelledby="aim-set">
      <div className="qm-sec-h">
        <h2 className="qm-eyebrow" id="aim-set">
          Sound and screen
        </h2>
      </div>
      <div className="grid gap-4">
        <div>
          <div className="mb-1.5 font-[550] text-ink">Sound guidance</div>
          <SegmentedTabs ariaLabel="Sound guidance" stretch options={SOUND_MODES} value={audioMode} onChange={onAudioMode} />
          <p className="mt-1.5 text-xs text-muted">
            {SOUND_MODES.find((m) => m.id === audioMode)?.hint} With sound on, readings keep coming while the screen is off or the phone is in a pocket.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button size="sm" onClick={onCycleVolume} title="Step through 40, 75 and 100 percent">
              Volume <span className="qm-fig">{Math.round(volume * 100)}%</span>
            </Button>
            <Button size="sm" onClick={onTestSound}>
              Play a test sound
            </Button>
          </div>
        </div>
        <div className="grid gap-4 border-t border-rule pt-4">
          <Switch
            label="Keep the screen on"
            description={
              !wakeSupported
                ? "Not available: the browser allows this only over HTTPS."
                : wakeEnabled && !wakeActive
                  ? "Asking the browser to keep the screen on."
                  : "Stops the display dimming while you are on the ladder."
            }
            checked={wakeEnabled && wakeSupported}
            onChange={onWake}
            disabled={!wakeSupported}
          />
          <Switch
            label="Keep all four antennas measuring"
            description="RX2 and RX3 go to sleep when no data flows. This sends a small burst each second to keep them awake."
            checked={keepAwake}
            onChange={onKeepAwake}
            disabled={keepAwakeBusy}
          />
          <Switch label="Vibrate on a new best" description="A short buzz when the reading beats the best so far. Phones only." checked={haptics} onChange={onHaptics} />
        </div>
        <p className="text-xs text-muted max-lg:hidden">
          Keys: <span className="qm-fig text-ink-2">0</span> all antennas, <span className="qm-fig text-ink-2">1</span> to <span className="qm-fig text-ink-2">4</span> one
          antenna, <span className="qm-fig text-ink-2">N</span> next, <span className="qm-fig text-ink-2">R</span> reset best, <span className="qm-fig text-ink-2">M</span> sound.
        </p>
      </div>
    </section>
  );
});
