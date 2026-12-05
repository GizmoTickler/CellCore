import { Button, Card, CardHeader, Field, SegmentedTabs, Switch } from "../../components/ui";
import { APPEARANCES, useAppearance, useThemeStore } from "../../stores/theme-store";
import { useUiStore } from "../../stores/ui-store";
import type { SystemController } from "./useSystemController";

/** Personal and display preferences. Security settings live in their own view. */
export function PreferencesView({ ctl }: { ctl: SystemController }) {
  const s = ctl.settings;
  const useF = ctl.useFahrenheit;
  const km = s?.measurementUnit === "km";
  const haptics = useThemeStore((st) => st.haptics);
  const setHaptics = useThemeStore((st) => st.setHaptics);
  const appearance = useAppearance();
  const setAppearance = useThemeStore((st) => st.setAppearance);
  const motionQuality = useThemeStore((st) => st.motionQuality);
  const setMotionQuality = useThemeStore((st) => st.setMotionQuality);
  const openSetup = useUiStore((st) => st.openSetup);
  const canVibrate = typeof navigator !== "undefined" && typeof navigator.vibrate === "function";
  const saving = ctl.busy === "settings";

  return (
    <>
      <Card className="!pt-0">
        <CardHeader title="Units" meta="Saved on the gateway" />
        <div className="border-t border-rule">
          <Field label="Temperature" hint={`Shown as ${ctl.fmtTemp(45)}.`}>
            <SegmentedTabs
              ariaLabel="Temperature unit"
              stretch
              value={useF ? "fahrenheit" : "celsius"}
              onChange={(u) => !saving && ctl.updateSettings({ temperatureUnit: u })}
              options={[
                { id: "celsius", label: "Celsius" },
                { id: "fahrenheit", label: "Fahrenheit" },
              ]}
            />
          </Field>
          <Field label="Distance to the tower" hint={`Shown as ${km ? "2.4 km" : "1.5 mi"}.`}>
            <SegmentedTabs
              ariaLabel="Distance unit"
              stretch
              value={km ? "km" : "mi"}
              onChange={(u) => !saving && ctl.updateSettings({ measurementUnit: u })}
              options={[
                { id: "mi", label: "Miles" },
                { id: "km", label: "Kilometres" },
              ]}
            />
          </Field>
        </div>
      </Card>

      <Card>
        <CardHeader title="Appearance" meta="Saved in this browser" />
        <div className="border-t border-rule">
          <Field label="Theme" hint="Auto follows this device's light or dark setting. Black is dark with a true black ground, for OLED phones.">
            <SegmentedTabs ariaLabel="Theme" stretch value={appearance} onChange={setAppearance} options={APPEARANCES.map((a) => ({ id: a.id, label: a.label }))} />
          </Field>
          <Field label="Reduce motion" hint="Values and layers change without transitions. This device's own reduced-motion setting is always respected.">
            <Switch checked={motionQuality === "reduced"} onChange={(on) => setMotionQuality(on ? "reduced" : "balanced")} ariaLabel="Reduce motion" />
          </Field>
          <Field
            label="Vibrate on confirmations"
            hint={canVibrate ? "A short vibration when an action is confirmed, and when Antenna Aim finds a new best position." : "This browser cannot vibrate the device."}
          >
            <Switch checked={haptics && canVibrate} disabled={!canVibrate} onChange={setHaptics} ariaLabel="Vibrate on confirmations" />
          </Field>
        </div>
      </Card>

      <Card>
        <CardHeader title="Setup guide" />
        <p className="max-w-prose text-ink-2">Three steps: set the password, check the SIM and APN, and aim the antenna. It changes nothing until you confirm each step.</p>
        <Button className="mt-3" onClick={openSetup}>
          Open the setup guide
        </Button>
      </Card>
    </>
  );
}
