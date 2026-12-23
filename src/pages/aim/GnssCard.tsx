import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Compass, RefreshCw } from "lucide-react";
import { QueryErrorBanner, Switch } from "@/components/ui";
import { MetricTile, StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import { getGnssStatus, setGnssConfig } from "@/lib/api";
import { formatClock, formatDate, formatWhen, NO_DATA } from "@/lib/format";
import { useToastStore } from "@/stores/toast-store";

function fixMeta(fixStatus: string | undefined): { label: string; tone: PillTone } {
  if (fixStatus === "3d") return { label: "3D FIX", tone: "good" };
  if (fixStatus === "2d") return { label: "2D FIX", tone: "warn" };
  return { label: fixStatus ? "NO FIX" : `FIX ${NO_DATA}`, tone: "neutral" };
}

const SESSION: Record<string, string> = {
  success: "Success",
  in_progress: "In progress",
  general_failure: "Failed",
  timeout: "Timed out",
  unknown: "Unknown",
};

export function GnssCard() {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState(false);

  const gnssQ = useQuery({
    queryKey: ["cellular-gnss"],
    queryFn: getGnssStatus,
    refetchInterval: 5_000,
  });

  const d = gnssQ.data;
  const fix = fixMeta(d?.fixStatus);
  const enabled = Boolean(d?.enabled);
  const autoSync = Boolean(d?.autoSyncOrigin);

  async function updateConfig(nextEnabled: boolean, nextAutoSync: boolean) {
    setBusy(true);
    try {
      const updated = await setGnssConfig({ enabled: nextEnabled, autoSyncOrigin: nextAutoSync });
      qc.setQueryData(["cellular-gnss"], updated);
      if (nextAutoSync) void qc.invalidateQueries({ queryKey: ["tower-finder"] });
      if (nextEnabled && updated.startError) {
        push("GNSS is on, but the receiver did not start", "error", `${updated.startError}. The gateway tries again every minute.`);
        return;
      }
      push(
        nextEnabled ? "GNSS receiver updated" : "GNSS receiver disabled",
        "success",
        nextEnabled && nextAutoSync ? "Valid fixes will sync Antenna Origin (wear-throttled)" : undefined
      );
    } catch (e) {
      push("GNSS update failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const altitude = d?.altitudeMslM ?? d?.altitudeWrtEllipsoidM;
  const coords = d?.redacted
    ? "Redacted"
    : d?.latitude != null && d?.longitude != null
      ? `${d.latitude.toFixed(6)}, ${d.longitude.toFixed(6)}`
      : NO_DATA;

  const constellations = [
    { key: "GPS", c: d?.constellations?.gps },
    { key: "GLONASS", c: d?.constellations?.glonass },
    { key: "Galileo", c: d?.constellations?.galileo },
    { key: "BeiDou", c: d?.constellations?.beidou },
  ];

  return (
    <StudioCard
      title="Built-In GNSS (QMI_LOC)"
      subtitle="Native AF_QIPCRTR satellite receiver · opt-in position & origin sync"
      badge={
        <div className="flex items-center gap-1.5">
          <StatusPill tone={fix.tone} dot mono>
            {fix.label}
          </StatusPill>
          {d && !d.serviceAvailable && (
            <StatusPill tone="neutral" mono>
              LOC Offline
            </StatusPill>
          )}
        </div>
      }
      action={
        <button
          type="button"
          onClick={() => void gnssQ.refetch()}
          disabled={gnssQ.isFetching}
          className="og-btn og-btn-sm"
          aria-label="Refresh GNSS status"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${gnssQ.isFetching ? "animate-spin" : ""}`} aria-hidden />
          Refresh
        </button>
      }
    >
      <QueryErrorBanner title="GNSS telemetry unavailable" error={gnssQ.error} onRetry={() => void gnssQ.refetch()} className="mb-3" />

      {enabled && d?.startError && (
        <p className="mb-3 rounded-xl border border-warn/50 bg-warn-soft px-3 py-2 text-xs text-warn-ink">
          The receiver is not running: {d.startError}. The gateway tries again every minute.
        </p>
      )}

      <div className="mb-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <div className="rounded-xl border border-rule bg-raised/60 px-3 py-2.5">
          <Switch
            checked={enabled}
            disabled={busy || !d}
            onChange={(next) => void updateConfig(next, autoSync)}
            label="Enable GNSS Receiver"
            description="Opens QMI_LOC session over AF_QIPCRTR only while opted in"
          />
        </div>
        <div className="rounded-xl border border-rule bg-raised/60 px-3 py-2.5">
          <Switch
            checked={autoSync}
            disabled={busy || !d}
            onChange={(next) => void updateConfig(enabled, next)}
            label="Auto-Sync Antenna Origin"
            description="Updates Tower Finder origin on >=25 m shift or 5 min cadence"
          />
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4">
        <div className="col-span-2">
        <MetricTile
          label="Coordinates"
          value={coords}
          hint={d?.headingDeg != null ? `Hdg ${d.headingDeg.toFixed(0)}°` : undefined}
          mono
        />
        </div>
        <MetricTile
          label="Altitude"
          value={altitude != null ? altitude.toFixed(1) : NO_DATA}
          unit={altitude != null ? "m" : undefined}
          hint={d?.altitudeMslM != null ? "Above sea level" : altitude != null ? "Above the ellipsoid" : undefined}
        />
        <MetricTile
          label="Horiz. Unc."
          value={d?.horUncCircularM != null ? `±${d.horUncCircularM.toFixed(1)}` : NO_DATA}
          unit={d?.horUncCircularM != null ? "m" : undefined}
          tone={d?.horUncCircularM != null && d.horUncCircularM <= 10 ? "good" : "neutral"}
        />
        <MetricTile
          label="HDOP"
          value={d?.dop?.hdop != null ? d.dop.hdop.toFixed(2) : NO_DATA}
          hint={d?.dop ? `P ${d.dop.pdop.toFixed(1)} · V ${d.dop.vdop.toFixed(1)}` : undefined}
        />
        <MetricTile
          label="Peak C/N0"
          value={d?.peakCn0DbHz != null ? d.peakCn0DbHz.toFixed(1) : NO_DATA}
          unit={d?.peakCn0DbHz != null ? "dB-Hz" : undefined}
          tone={d?.peakCn0DbHz != null && d.peakCn0DbHz >= 35 ? "good" : "neutral"}
        />
        <MetricTile
          label="Satellites"
          value={d ? `${d.satellitesUsed}/${d.satellitesVisible}` : NO_DATA}
          hint="Used / Visible"
        />
        <MetricTile
          label="Speed"
          value={d?.speedHorizontalMps != null ? d.speedHorizontalMps.toFixed(1) : NO_DATA}
          unit={d?.speedHorizontalMps != null ? "m/s" : undefined}
          hint={d?.speedHorizontalMps != null ? `${(d.speedHorizontalMps * 3.6).toFixed(1)} km/h` : undefined}
        />
        <MetricTile label="Position time" value={formatClock(d?.timestampUtcMs, true)} hint={d?.timestampUtcMs ? formatDate(d.timestampUtcMs) : undefined} />
        <MetricTile
          label="Session"
          value={d?.sessionStatus ? (SESSION[d.sessionStatus] ?? d.sessionStatus) : NO_DATA}
          tone={d?.sessionStatus === "success" ? "good" : d?.sessionStatus === "general_failure" || d?.sessionStatus === "timeout" ? "warn" : "neutral"}
        />
        <MetricTile label="Last report" value={formatWhen(d?.updatedAt)} />
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-rule bg-fill/40 px-3 py-2 text-xs">
        <span className="inline-flex items-center gap-1.5 font-semibold text-ink-2">
          <Compass className="h-3.5 w-3.5 text-accent" aria-hidden />
          Constellations
        </span>
        <div className="flex flex-wrap items-center gap-1.5">
          {constellations.map(({ key, c }) => (
            <span
              key={key}
              className="tabular inline-flex items-center gap-1 rounded-full border border-rule bg-raised px-2 py-0.5 font-mono text-[11px] text-ink"
            >
              <span className="text-muted">{key}</span>
              <span className="font-semibold">{c ? `${c.used}/${c.visible}` : NO_DATA}</span>
            </span>
          ))}
        </div>
      </div>
    </StudioCard>
  );
}
