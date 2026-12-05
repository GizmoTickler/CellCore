import { Compass, Ruler, Thermometer } from "lucide-react";
import { Button, Card, CardHeader, SegmentedTabs, Switch } from "../../components/ui";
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

  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <Card>
        <CardHeader title="Units" subtitle="How temperatures and tower distances are shown" icon={<Ruler className="h-4 w-4" />} />
        <div className="divide-y divide-line">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4">
        <div className="flex items-center gap-2.5 min-w-0">
          <Thermometer className="h-4 w-4 text-muted shrink-0" />
          <div>
            <div className="text-[13px] font-semibold text-ink">Temperature</div>
            <div className="text-[12px] text-muted qm-tabular">e.g. {ctl.fmtTemp(45)}</div>
          </div>
        </div>
        <SegmentedTabs
          value={useF ? "fahrenheit" : "celsius"}
          onChange={(u) => ctl.updateSettings({ temperatureUnit: u })}
          options={[
            { id: "celsius", label: "°C" },
            { id: "fahrenheit", label: "°F" },
          ]}
        />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 pt-4">
        <div className="flex items-center gap-2.5 min-w-0">
          <Ruler className="h-4 w-4 text-muted shrink-0" />
          <div>
            <div className="text-[13px] font-semibold text-ink">Tower distance</div>
            <div className="text-[12px] text-muted qm-tabular">e.g. {km ? "2.4 km" : "1.5 mi"}</div>
          </div>
        </div>
        <SegmentedTabs
          value={km ? "km" : "mi"}
          onChange={(u) => ctl.updateSettings({ measurementUnit: u })}
          options={[
            { id: "mi", label: "Miles" },
            { id: "km", label: "km" },
          ]}
        />
          </div>
        </div>
      </Card>

      <div className="space-y-5 min-w-0">
        <Card>
          <CardHeader title="Appearance" subtitle="Saved in this browser. Auto follows this device's light or dark setting." />
          <div className="space-y-4">
            <SegmentedTabs ariaLabel="Appearance" stretch value={appearance} onChange={setAppearance} options={APPEARANCES.map((a) => ({ id: a.id, label: a.label }))} />
            <Switch
              label="Reduce motion"
              description="Values and layers change without transitions. Also follows this device's reduced-motion setting."
              checked={motionQuality === "reduced"}
              onChange={(on) => setMotionQuality(on ? "reduced" : "balanced")}
            />
            <Switch
              label="Vibrate on confirmations"
              description={canVibrate ? "A short vibration when an action is confirmed or a peak is found in Antenna Aim" : "This browser has no vibration support"}
              checked={haptics && canVibrate}
              disabled={!canVibrate}
              onChange={setHaptics}
            />
          </div>
        </Card>
        <Card>
          <CardHeader title="Setup guide" subtitle="Password, SIM and APN, and antenna aiming, one step at a time" icon={<Compass className="h-4 w-4" />} />
          <Button variant="secondary" onClick={openSetup}>
            Run the setup guide
          </Button>
        </Card>
      </div>
    </div>
  );
}
