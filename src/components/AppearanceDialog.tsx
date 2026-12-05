import { Check, Monitor, Moon, Sun } from "lucide-react";
import { playHudLock } from "../lib/hud-fx";
import { cn } from "../lib/utils";
import { LAYOUTS, SKINS, skinMeta, useThemeStore, type MotionQuality, type ThemeMode } from "../stores/theme-store";
import { Modal, Switch } from "./ui";

const MOTION_OPTIONS: ReadonlyArray<{ id: MotionQuality; label: string; hint: string }> = [
  { id: "full", label: "Full", hint: "All animation, including ambient loops" },
  { id: "balanced", label: "Balanced", hint: "Transitions only, no ambient loops" },
  { id: "reduced", label: "Reduced", hint: "No animation" },
];

const MODES: ReadonlyArray<{ id: ThemeMode; label: string; icon: React.ReactNode }> = [
  { id: "auto", label: "Auto", icon: <Monitor className="h-3.5 w-3.5" /> },
  { id: "light", label: "Light", icon: <Sun className="h-3.5 w-3.5" /> },
  { id: "dark", label: "Dark", icon: <Moon className="h-3.5 w-3.5" /> },
];

const choice = "qm-touch flex items-center justify-center gap-1.5 rounded-xl border px-2.5 py-2 text-[12.5px] font-bold transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed";
const chosen = "border-ember bg-ember-soft text-ember-ink";
const idle = "border-line text-ink-2 hover:border-line-strong hover:text-ink";

/** Theme, mode, layout, motion and feedback. Saved in this browser only. */
export default function AppearanceDialog({ onClose }: { onClose: () => void }) {
  const skin = useThemeStore((s) => s.skin);
  const setSkin = useThemeStore((s) => s.setSkin);
  const themeMode = useThemeStore((s) => s.themeMode);
  const setThemeMode = useThemeStore((s) => s.setThemeMode);
  const layoutPref = useThemeStore((s) => s.layoutPref);
  const setLayoutPref = useThemeStore((s) => s.setLayoutPref);
  const motionQuality = useThemeStore((s) => s.motionQuality);
  const setMotionQuality = useThemeStore((s) => s.setMotionQuality);
  const hudSfx = useThemeStore((s) => s.hudSfx);
  const setHudSfx = useThemeStore((s) => s.setHudSfx);
  const haptics = useThemeStore((s) => s.haptics);
  const setHaptics = useThemeStore((s) => s.setHaptics);
  const meta = skinMeta(skin);
  const activeMotion = MOTION_OPTIONS.find((m) => m.id === motionQuality) ?? MOTION_OPTIONS[0];
  const canVibrate = typeof navigator !== "undefined" && typeof navigator.vibrate === "function";

  return (
    <Modal open onClose={onClose} title="Appearance">
      <div className="space-y-5">
        <div role="group" aria-labelledby="qm-ap-theme">
          <div id="qm-ap-theme" className="qm-eyebrow mb-2">
            Theme
          </div>
          <div className="grid grid-cols-2 gap-2">
            {SKINS.map((sk) => {
              const on = sk.id === skin;
              return (
                <button
                  key={sk.id}
                  type="button"
                  onClick={() => setSkin(sk.id)}
                  aria-pressed={on}
                  className={cn("flex min-h-[52px] items-center gap-2.5 rounded-xl border p-2 text-left transition-colors cursor-pointer", on ? "border-ember bg-ember-soft" : "border-line hover:border-line-strong")}
                >
                  <span aria-hidden className="block h-9 w-9 shrink-0 rounded-lg ring-1 ring-line-strong" style={{ background: sk.swatch }} />
                  <span className="min-w-0">
                    <span className={cn("block text-[13px] font-bold truncate", on ? "text-ember-ink" : "text-ink")}>{sk.label}</span>
                    <span className="block text-[11px] text-muted leading-snug">{sk.hint}</span>
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div role="group" aria-labelledby="qm-ap-mode">
            <div id="qm-ap-mode" className="qm-eyebrow mb-2">
              Mode
            </div>
            <div className="grid grid-cols-3 gap-1.5">
              {MODES.map((m) => (
                <button key={m.id} type="button" disabled={meta.darkOnly} aria-pressed={themeMode === m.id && !meta.darkOnly} onClick={() => setThemeMode(m.id)} className={cn(choice, themeMode === m.id && !meta.darkOnly ? chosen : idle)}>
                  {m.icon}
                  {m.label}
                </button>
              ))}
            </div>
            <p className="mt-1.5 text-[11.5px] text-muted">{meta.darkOnly ? `${meta.label} is always dark.` : "Auto follows this device's light or dark setting."}</p>
          </div>
          <div role="group" aria-labelledby="qm-ap-layout">
            <div id="qm-ap-layout" className="qm-eyebrow mb-2">
              Layout (desktop)
            </div>
            <div className="space-y-1">
              {LAYOUTS.map((l) => {
                const on = l.id === layoutPref;
                return (
                  <button
                    key={l.id}
                    type="button"
                    aria-pressed={on}
                    onClick={() => setLayoutPref(l.id)}
                    className={cn("qm-touch flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-[12.5px] font-semibold transition-colors cursor-pointer", on ? "bg-ember-soft text-ember-ink" : "text-ink-2 hover:bg-sunk")}
                  >
                    <span>
                      {l.label}
                      {l.id === "auto" && <span className="ml-1 font-normal text-muted">({LAYOUTS.find((x) => x.id === meta.layout)?.label})</span>}
                    </span>
                    {on && <Check className="h-3.5 w-3.5" aria-hidden />}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <div className="border-t border-line pt-4 space-y-4">
          <div role="group" aria-labelledby="qm-ap-motion">
            <div className="flex items-baseline justify-between gap-2 mb-1.5">
              <span id="qm-ap-motion" className="qm-eyebrow">
                Motion
              </span>
              <span className="text-[11.5px] text-muted">{activeMotion.hint}</span>
            </div>
            <div className="grid grid-cols-3 gap-1.5">
              {MOTION_OPTIONS.map((opt) => (
                <button key={opt.id} type="button" aria-pressed={opt.id === motionQuality} onClick={() => setMotionQuality(opt.id)} className={cn(choice, opt.id === motionQuality ? chosen : idle)}>
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
          <Switch
            label="Sounds"
            description="Short tones for navigation and completed actions"
            checked={hudSfx}
            onChange={(next) => {
              setHudSfx(next);
              if (next) playHudLock();
            }}
          />
          <Switch
            label="Vibration"
            description={canVibrate ? "A short vibration when an action is confirmed" : "This browser has no vibration support"}
            checked={haptics && canVibrate}
            disabled={!canVibrate}
            onChange={(next) => {
              setHaptics(next);
              if (next) navigator.vibrate?.(12);
            }}
          />
        </div>
      </div>
    </Modal>
  );
}
