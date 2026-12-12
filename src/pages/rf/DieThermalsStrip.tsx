import { useQuery } from "@tanstack/react-query";
import { Flame, ShieldCheck, Thermometer } from "lucide-react";
import { StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import { getCellularDsp } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { useWsStore } from "@/stores/ws-store";

interface TmdDevice {
  name: string;
  currentLevel?: number;
  level?: number;
  maxLevel?: number;
  throttling?: boolean;
}

interface DspResp {
  dsp?: {
    qrtrAvailable?: boolean;
    anyThrottling?: boolean;
    sarRfState?: number | null;
    sarLabel?: string;
    tmdDevices?: TmdDevice[];
  };
  tmdThrottling?: boolean;
  sarState?: number;
}

function tempTone(c: number): PillTone {
  if (c >= 85) return "bad";
  if (c >= 75) return "warn";
  if (c >= 60) return "accent";
  return "good";
}

function fmtTemp(c: number, unit: "celsius" | "fahrenheit"): string {
  if (unit === "fahrenheit") return `${((c * 9) / 5 + 32).toFixed(0)}°F`;
  return `${c.toFixed(1)}°C`;
}

function shortSensorName(raw: string): string {
  return raw
    .replace(/-thermal$/i, "")
    .replace(/_thermal$/i, "")
    .replace(/-usr$/i, "")
    .replace(/_/g, " ")
    .slice(0, 18);
}

export function DieThermalsStrip() {
  const thermals = useWsStore((s) => s.modem?.thermals ?? []);
  const tempUnit = useWsStore((s) => s.settings?.temperatureUnit ?? "celsius");

  const dspQ = useQuery({
    queryKey: ["cellular-dsp"],
    queryFn: () => getCellularDsp<DspResp>(),
    refetchInterval: 30_000,
    staleTime: 15_000,
  });

  const dsp = dspQ.data?.dsp;
  const tmdDevices = dsp?.tmdDevices ?? [];
  const anyThrottling = Boolean(dsp?.anyThrottling ?? dspQ.data?.tmdThrottling);
  const sarState = dsp?.sarRfState ?? dspQ.data?.sarState ?? null;
  const sarLabel =
    dsp?.sarLabel ||
    (sarState == null ? "SAR N/A" : sarState === 0 ? "SAR 0 (No Backoff)" : `SAR Backoff State ${sarState}`);
  const maxC = thermals.length > 0 ? Math.max(...thermals.map((t) => t.celsius)) : null;

  return (
    <StudioCard
      title="Modem & PA Die Thermals · DSP Mitigation"
      subtitle="Live thermal zones alongside QMI_TMD throttling levels and RF SAR backoff state"
      badge={
        <div className="flex flex-wrap items-center gap-1.5">
          {maxC != null && (
            <StatusPill tone={tempTone(maxC)} mono>
              <Thermometer className="h-3 w-3" aria-hidden />
              Peak {fmtTemp(maxC, tempUnit)}
            </StatusPill>
          )}
          <StatusPill tone={anyThrottling ? "warn" : "good"} dot>
            {anyThrottling ? (
              <>
                <Flame className="h-3 w-3" aria-hidden />
                TMD Throttling
              </>
            ) : (
              <>
                <ShieldCheck className="h-3 w-3" aria-hidden />
                TMD Nominal
              </>
            )}
          </StatusPill>
          <StatusPill tone={sarState != null && sarState > 0 ? "warn" : "neutral"} mono>
            {sarLabel}
          </StatusPill>
        </div>
      }
    >
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        {/* Die Thermal Sensors */}
        <div className="space-y-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-[0.04em] text-muted">
            Die &amp; PA Thermal Zones ({thermals.length})
          </div>
          {thermals.length === 0 ? (
            <div className="rounded-xl border border-rule bg-raised/60 px-3 py-2 text-xs text-muted">
              No thermal sensors reported yet ({NO_DATA}).
            </div>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {thermals.map((t) => (
                <StatusPill key={t.sensor} tone={tempTone(t.celsius)} mono>
                  <span>{shortSensorName(t.sensor)}</span>
                  <span className="tabular font-bold">{fmtTemp(t.celsius, tempUnit)}</span>
                </StatusPill>
              ))}
            </div>
          )}
        </div>

        {/* QMI_TMD Thermal Mitigation Devices */}
        <div className="space-y-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-[0.04em] text-muted">
            QMI_TMD Mitigation Devices ({tmdDevices.length})
          </div>
          {tmdDevices.length === 0 ? (
            <div className="rounded-xl border border-rule bg-raised/60 px-3 py-2 text-xs text-muted">
              {dspQ.isLoading ? "Polling QMI_TMD over AF_QIPCRTR…" : "No active QMI_TMD mitigation devices reported."}
            </div>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {tmdDevices.map((d) => {
                const lvl = d.currentLevel ?? d.level ?? 0;
                const hot = Boolean(d.throttling || lvl > 0);
                return (
                  <StatusPill key={d.name} tone={hot ? "warn" : "good"} mono>
                    <span>{d.name}</span>
                    <span className="tabular">
                      L{lvl}
                      {d.maxLevel != null ? `/${d.maxLevel}` : ""}
                    </span>
                  </StatusPill>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </StudioCard>
  );
}
