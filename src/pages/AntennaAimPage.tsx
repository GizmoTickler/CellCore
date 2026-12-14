import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Cable, MapPin, Satellite } from "lucide-react";
import { StudioCard } from "@/components/shell/OrbitalPrimitives";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { controlAntennaAlign, getAntennaAlign, getTowerFinder } from "@/lib/api";
import { useSubRoute } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { holdTelemetry, useWsStore } from "@/stores/ws-store";
import type { AntennaAlignState } from "@/types/cellcore";
import { AimSightlineMap } from "./aim/AimSightlineMap";
import { AntennaJackMapper } from "./aim/AntennaJackMapper";
import { GnssCard } from "./aim/GnssCard";
import { RooftopAimCockpit } from "./aim/RooftopAimCockpit";
import { buildTargetFromTower, type TowerFinderResp } from "./aim/tower-geo";

function useIsDesktopMd(): boolean {
  const [matches, setMatches] = useState(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(min-width: 768px)").matches
      : true
  );
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(min-width: 768px)");
    const onChange = (ev: MediaQueryListEvent) => setMatches(ev.matches);
    setMatches(mq.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);
  return matches;
}

export function AntennaAimPage() {
  const isDesktop = useIsDesktopMd();
  const [aimSub] = useSubRoute("/aim", ["compass", "map"] as const, "compass");
  const align = useWsStore((s) => s.antennaAlign);
  const modem = useWsStore((s) => s.modem);
  const setAntennaAlign = useWsStore((s) => s.setAntennaAlign);
  const sendWsCommand = useWsStore((s) => s.sendWsCommand);

  const [leaseError, setLeaseError] = useState<unknown>(null);
  const [busyReset, setBusyReset] = useState(false);
  const [toolsOpen, setToolsOpen] = useState(false);
  const [toolsTab, setToolsTab] = useState<"towers" | "jacks" | "gnss">("towers");
  const [selectedTowerId, setSelectedTowerId] = useState<string | null>(null);

  const towerQ = useQuery({
    queryKey: ["tower-finder"],
    queryFn: () => getTowerFinder<TowerFinderResp>(),
    staleTime: 30_000,
  });

  const taMeters =
    align?.taMeters ??
    modem?.timeAdvance?.activeMeters ??
    modem?.timeAdvance?.nr5gMeters ??
    modem?.timeAdvance?.lteMeters ??
    null;

  // Derive live targetBearingDeg for AimPolarCompass from selected pinned tower or backend activeTarget
  const activeBearingDeg = useMemo<number | null>(() => {
    const data = towerQ.data;
    if (!data) return null;
    const origin = data.home ?? (data.gnssOrigin ? { lat: data.gnssOrigin.lat, lon: data.gnssOrigin.lon } : null);
    if (selectedTowerId && origin) {
      const picked = (data.pinnedTowers ?? []).find((t) => t.id === selectedTowerId);
      const t = buildTargetFromTower(origin, picked, taMeters);
      if (t) return t.trueNorthBearingDeg ?? t.bearingDeg;
    }
    if (data.activeTarget) {
      return data.activeTarget.trueNorthBearingDeg ?? data.activeTarget.bearingDeg;
    }
    const fallback = buildTargetFromTower(origin, data.pinnedTowers?.[0], taMeters);
    return fallback ? (fallback.trueNorthBearingDeg ?? fallback.bearingDeg) : null;
  }, [towerQ.data, selectedTowerId, taMeters]);

  // Maintain 400ms fast-RF polling lease and keep telemetry open while on the rooftop
  useEffect(() => {
    let active = true;
    const releaseHold = holdTelemetry();
    sendWsCommand({ action: "set_fast_rf", enabled: true });

    const renew = async () => {
      try {
        const res = (await controlAntennaAlign({
          active: true,
          resetPeaks: false,
          keepAwake: true,
        })) as { align?: AntennaAlignState };
        if (active) {
          setLeaseError(null);
          if (res?.align) {
            setAntennaAlign(res.align);
          } else {
            const snap = await getAntennaAlign<{ align?: AntennaAlignState }>();
            if (active && snap?.align) setAntennaAlign(snap.align);
          }
        }
      } catch (e) {
        if (active) setLeaseError(e);
      }
    };

    void renew();
    const id = window.setInterval(() => void renew(), 120_000);

    return () => {
      active = false;
      window.clearInterval(id);
      releaseHold();
      sendWsCommand({ action: "set_fast_rf", enabled: false });
      void controlAntennaAlign({ active: false, resetPeaks: false, keepAwake: false }).catch((e) => {
        useToastStore.getState().push("Align stop warning", "info", e instanceof Error ? e.message : String(e));
      });
    };
  }, [sendWsCommand, setAntennaAlign]);

  async function onResetPeaks() {
    setBusyReset(true);
    try {
      const res = (await controlAntennaAlign({
        active: true,
        resetPeaks: true,
        keepAwake: true,
      })) as { align?: AntennaAlignState };
      if (res?.align) setAntennaAlign(res.align);
      useToastStore.getState().push("Peak-hold watermarks reset", "info");
    } catch (e) {
      useToastStore.getState().push("Reset peak failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyReset(false);
    }
  }

  return (
    <div className="space-y-2 md:space-y-4">
      {leaseError != null && (
        <QueryErrorBanner
          title="Fast-RF alignment lease error"
          error={leaseError}
          onRetry={() => {
            void controlAntennaAlign({ active: true, resetPeaks: false, keepAwake: true })
              .then((r) => {
                setLeaseError(null);
                const payload = r as { align?: AntennaAlignState };
                if (payload?.align) setAntennaAlign(payload.align);
              })
              .catch((e) => setLeaseError(e));
          }}
        />
      )}

      {/* Top Row: Rooftop Cockpit (always visible, mobile zero-scroll) + Desktop Tower Finder */}
      <div
        data-aim-mode={aimSub}
        className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,55fr)_minmax(400px,45fr)]"
      >
        <RooftopAimCockpit
          align={align}
          targetBearingDeg={activeBearingDeg}
          selectedTowerId={selectedTowerId}
          onSelectTower={setSelectedTowerId}
          onResetPeaks={onResetPeaks}
          busyReset={busyReset}
          onOpenTools={() => {
            setToolsTab("towers");
            setToolsOpen(true);
          }}
          onOpenGnss={() => {
            setToolsTab("gnss");
            setToolsOpen(true);
          }}
        />

        {isDesktop && (
          <div>
            <StudioCard
              title="Tower Finder & Sightline"
              subtitle="WGS-84 azimuth bearing, Timing Advance ring, CellMapper deep link & pinned tower targets"
            >
              <AimSightlineMap
                taMeters={taMeters}
                compact={false}
                selectedTowerId={selectedTowerId}
                onSelectTower={setSelectedTowerId}
              />
            </StudioCard>
          </div>
        )}
      </div>

      {/* Desktop Expanded Lower Studio: mount only on desktop viewports so phones never poll hidden GNSS */}
      {isDesktop && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <AntennaJackMapper align={align} />
          <GnssCard />
        </div>
      )}

      {/* Unified Mobile Drawer: Tower Finder + 4-Port JackMapper + Built-In GNSS */}
      <InspectorSheet
        open={toolsOpen}
        onClose={() => setToolsOpen(false)}
        title="Tower Finder, Jacks & GNSS"
        subtitle="Cell sightline, 4-port coax balance & QMI_LOC satellite receiver"
      >
        <div className="space-y-4">
          <div className="grid grid-cols-3 gap-1 rounded-xl border border-rule bg-raised p-1">
            <button
              type="button"
              onClick={() => setToolsTab("towers")}
              className={
                toolsTab === "towers"
                  ? "inline-flex items-center justify-center gap-1 rounded-lg bg-accent px-2 py-1.5 text-xs font-semibold text-on-accent"
                  : "inline-flex items-center justify-center gap-1 rounded-lg px-2 py-1.5 text-xs font-medium text-ink-2 hover:bg-fill"
              }
            >
              <MapPin className="h-3.5 w-3.5 shrink-0" aria-hidden />
              Towers
            </button>
            <button
              type="button"
              onClick={() => setToolsTab("jacks")}
              className={
                toolsTab === "jacks"
                  ? "inline-flex items-center justify-center gap-1 rounded-lg bg-accent px-2 py-1.5 text-xs font-semibold text-on-accent"
                  : "inline-flex items-center justify-center gap-1 rounded-lg px-2 py-1.5 text-xs font-medium text-ink-2 hover:bg-fill"
              }
            >
              <Cable className="h-3.5 w-3.5 shrink-0" aria-hidden />
              4-Port Jacks
            </button>
            <button
              type="button"
              onClick={() => setToolsTab("gnss")}
              className={
                toolsTab === "gnss"
                  ? "inline-flex items-center justify-center gap-1 rounded-lg bg-accent px-2 py-1.5 text-xs font-semibold text-on-accent"
                  : "inline-flex items-center justify-center gap-1 rounded-lg px-2 py-1.5 text-xs font-medium text-ink-2 hover:bg-fill"
              }
            >
              <Satellite className="h-3.5 w-3.5 shrink-0" aria-hidden />
              GNSS
            </button>
          </div>

          {toolsTab === "towers" ? (
            <AimSightlineMap
              taMeters={taMeters}
              compact={false}
              selectedTowerId={selectedTowerId}
              onSelectTower={setSelectedTowerId}
            />
          ) : toolsTab === "jacks" ? (
            <AntennaJackMapper align={align} />
          ) : (
            <GnssCard />
          )}
        </div>
      </InspectorSheet>
    </div>
  );
}
