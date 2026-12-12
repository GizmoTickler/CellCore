import { useEffect, useState } from "react";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { controlAntennaAlign, getAntennaAlign } from "@/lib/api";
import { useSubRoute } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { holdTelemetry, useWsStore } from "@/stores/ws-store";
import type { AntennaAlignState } from "@/types/cellcore";
import { GnssCard } from "./aim/GnssCard";
import { RooftopAimCockpit } from "./aim/RooftopAimCockpit";

export function AntennaAimPage() {
  const [aimSub] = useSubRoute("/aim", ["compass", "map"] as const, "compass");
  const align = useWsStore((s) => s.antennaAlign);
  const setAntennaAlign = useWsStore((s) => s.setAntennaAlign);
  const sendWsCommand = useWsStore((s) => s.sendWsCommand);
  const [leaseError, setLeaseError] = useState<unknown>(null);
  const [busyReset, setBusyReset] = useState(false);
  const [gnssOpen, setGnssOpen] = useState(false);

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
      <div data-aim-mode={aimSub}>
        <RooftopAimCockpit
          align={align}
          onResetPeaks={onResetPeaks}
          busyReset={busyReset}
          onOpenGnss={() => setGnssOpen(true)}
        />
      </div>
      <div className="hidden md:block">
        <GnssCard />
      </div>
      <InspectorSheet
        open={gnssOpen}
        onClose={() => setGnssOpen(false)}
        title="Built-In GNSS Receiver"
        subtitle="QMI_LOC satellite fix & Tower Finder origin sync"
      >
        <GnssCard />
      </InspectorSheet>
    </div>
  );
}
