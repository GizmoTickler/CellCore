import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Compass,
  Globe,
  MapPin,
  Radio,
  RefreshCw,
  Rocket,
  Satellite,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import { StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import {
  getDiagnosticsHealth,
  getGnssStatus,
  getSecurityAudit,
  getTowerFinder,
  saveTowerFinder,
  setGnssConfig,
} from "@/lib/api";
import { parseLatLonInput } from "@/lib/rf";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";

interface TowerFinderResp {
  home?: { lat: number; lon: number; label?: string } | null;
}

interface DiagnosticsHealthResp {
  checks?: Array<{ label: string; ok: boolean; detail: string }>;
  passed?: number;
  total?: number;
}

type Rec = Record<string, unknown>;

export function WizardStepFinish({
  finishing,
  onComplete,
}: {
  finishing: boolean;
  onComplete: () => void;
}) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const modem = useWsStore((s) => s.modem);

  const [coordsInput, setCoordsInput] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const towerQ = useQuery({
    queryKey: ["tower-finder"],
    queryFn: () => getTowerFinder<TowerFinderResp>(),
    retry: false,
  });

  const gnssQ = useQuery({
    queryKey: ["cellular-gnss"],
    queryFn: getGnssStatus,
    refetchInterval: 8_000,
    retry: false,
  });

  const healthQ = useQuery({
    queryKey: ["diagnostics-health"],
    queryFn: () => getDiagnosticsHealth<DiagnosticsHealthResp>(),
    retry: false,
  });

  const secQ = useQuery({
    queryKey: ["security-audit"],
    queryFn: () => getSecurityAudit<Rec>(),
    retry: false,
  });

  const gnss = gnssQ.data;
  const hasGnssFix = Boolean(gnss && gnss.latitude != null && gnss.longitude != null && !gnss.redacted);
  const savedHome = towerQ.data?.home ?? null;

  async function saveCoords(lat: number, lon: number, label: string) {
    await saveTowerFinder({ home: { lat, lon, label } });
    setCoordsInput("");
    void qc.invalidateQueries({ queryKey: ["tower-finder"] });
    push("Antenna home location saved", "success", `${lat.toFixed(5)}, ${lon.toFixed(5)}`);
  }

  async function onUseGnss() {
    setBusy("gnss");
    try {
      if (hasGnssFix && gnss?.latitude != null && gnss?.longitude != null) {
        await saveCoords(gnss.latitude, gnss.longitude, "GNSS Origin");
      } else {
        const updated = await setGnssConfig({ enabled: true, autoSyncOrigin: true });
        qc.setQueryData(["cellular-gnss"], updated);
        if (updated.latitude != null && updated.longitude != null && !updated.redacted) {
          await saveCoords(updated.latitude, updated.longitude, "GNSS Origin");
        } else {
          push("QMI_LOC GNSS enabled", "success", "Origin will sync automatically once satellite lock is acquired.");
        }
      }
    } catch (e) {
      push("GNSS location capture failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  function onUseBrowserGeo() {
    if (typeof navigator === "undefined" || !("geolocation" in navigator)) {
      push("Geolocation unavailable", "error", "This browser does not expose geolocation in the current context.");
      return;
    }
    setBusy("geo");
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        void saveCoords(pos.coords.latitude, pos.coords.longitude, "Browser Location")
          .catch((e) => push("Failed to save coordinates", "error", e instanceof Error ? e.message : String(e)))
          .finally(() => setBusy(null));
      },
      (err) => {
        setBusy(null);
        push("Browser geolocation denied", "error", err.message || "Enter coordinates manually below.");
      },
      { enableHighAccuracy: true, timeout: 10_000 }
    );
  }

  async function onSaveManualCoords(ev: FormEvent) {
    ev.preventDefault();
    const parsed = parseLatLonInput(coordsInput);
    if (!parsed) {
      push("Invalid coordinates", "error", "Enter lat, lon (e.g. 37.7749, -122.4194).");
      return;
    }
    setBusy("manual");
    try {
      await saveCoords(parsed.lat, parsed.lon, "Antenna Origin");
    } catch (e) {
      push("Failed to save coordinates", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  // Readiness synthesis
  const checks = healthQ.data?.checks ?? [];
  const simCheck = checks.find((c) => c.label.toLowerCase().includes("sim"));
  const regCheck = checks.find((c) => c.label.toLowerCase().includes("registration"));
  const wwanCheck = checks.find((c) => c.label.toLowerCase().includes("wwan"));
  const pingCheck = checks.find((c) => c.label.toLowerCase().includes("reachability") || c.label.toLowerCase().includes("ping"));

  const bearer = modem?.bearers?.[0] ?? null;
  const bearerIp = bearer?.ipv4 || bearer?.ipv6 || modem?.publicIp || null;
  const bearerUp = Boolean(wwanCheck?.ok || bearerIp);

  const auditRaw = (secQ.data?.audit && typeof secQ.data.audit === "object" ? secQ.data.audit : secQ.data) as Rec | undefined;
  const secPassed = typeof auditRaw?.passed === "number" ? auditRaw.passed : 0;
  const secTotal = typeof auditRaw?.total === "number" ? auditRaw.total : Array.isArray(auditRaw?.checks) ? auditRaw.checks.length : 0;
  const secPct = typeof auditRaw?.scorePct === "number" ? auditRaw.scorePct : secTotal > 0 ? Math.round((secPassed / secTotal) * 100) : 0;

  const readinessItems: Array<{
    id: string;
    label: string;
    detail: string;
    tone: PillTone;
    status: string;
    icon: typeof Radio;
  }> = [
    {
      id: "sim-reg",
      label: "Modem Registered & SIM State",
      detail: modem?.serving?.rat
        ? `${modem.serving.rat}${modem.serving.band ? ` · ${modem.serving.band}` : ""}${modem.operator ? ` · ${modem.operator}` : ""}`
        : simCheck?.detail || regCheck?.detail || "Awaiting SIM or cellular registration",
      tone: (simCheck?.ok && regCheck?.ok) || Boolean(modem?.serving?.rat) ? "good" : "warn",
      status: (simCheck?.ok && regCheck?.ok) || Boolean(modem?.serving?.rat) ? "READY" : "CHECK SIM",
      icon: Radio,
    },
    {
      id: "bearer",
      label: "Cellular Data Bearer & IP",
      detail: bearerUp
        ? `${bearer?.apn || "Default APN"} · ${bearerIp || "Bearer UP"}`
        : wwanCheck?.detail || "No active cellular IP bearer yet",
      tone: bearerUp ? "good" : "warn",
      status: bearerUp ? "LINK UP" : "STANDBY",
      icon: Wifi,
    },
    {
      id: "dns-ping",
      label: "DNS & Upstream Ping Health",
      detail: pingCheck
        ? `${pingCheck.detail} (${healthQ.data?.passed ?? 0}/${healthQ.data?.total ?? checks.length} checks)`
        : healthQ.isLoading
          ? "Probing diagnostics…"
          : "Upstream ping unavailable without active WAN bearer",
      tone: pingCheck?.ok ? "good" : healthQ.isLoading ? "neutral" : "warn",
      status: pingCheck?.ok ? "ONLINE" : healthQ.isLoading ? "CHECKING" : "OFFLINE",
      icon: Globe,
    },
    {
      id: "security",
      label: "TLS & Security Posture",
      detail: secTotal > 0 ? `${secPassed}/${secTotal} baseline hardening checks passing (${secPct}%)` : "Checking security audit…",
      tone: secPct >= 85 ? "good" : secPct >= 60 ? "accent" : "warn",
      status: secTotal > 0 ? `${secPct}%` : "PENDING",
      icon: ShieldCheck,
    },
  ];

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <StudioCard
          title="Antenna Home Location (Optional)"
          subtitle="Enables accurate tower bearing sightlines & Timing Advance distance in Antenna Aim"
          badge={
            <StatusPill tone={savedHome ? "good" : "neutral"} dot mono>
              {savedHome ? `${savedHome.lat.toFixed(4)}, ${savedHome.lon.toFixed(4)}` : "Not Set"}
            </StatusPill>
          }
        >
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={busy != null}
                onClick={() => void onUseGnss()}
                className="og-btn og-btn-sm"
              >
                <Satellite className="h-3.5 w-3.5 text-accent" aria-hidden />
                {busy === "gnss"
                  ? "Syncing GNSS…"
                  : hasGnssFix
                    ? "Save QMI_LOC GNSS Fix"
                    : "Enable QMI_LOC GNSS Fix"}
              </button>
              <button
                type="button"
                disabled={busy != null}
                onClick={onUseBrowserGeo}
                className="og-btn og-btn-sm"
              >
                <Compass className="h-3.5 w-3.5 text-accent" aria-hidden />
                {busy === "geo" ? "Locating…" : "Use Browser Geolocation"}
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 rounded-xl border border-rule bg-fill/40 px-3 py-2 text-[11px] text-muted">
              <MapPin className="h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
              <span>
                GNSS status:{" "}
                <strong className="font-mono text-ink">
                  {gnss?.fixStatus ? gnss.fixStatus.toUpperCase() : "IDLE"}
                </strong>
                {gnss && ` · ${gnss.satellitesUsed}/${gnss.satellitesVisible} sats`}
                {hasGnssFix && gnss?.latitude != null && gnss?.longitude != null
                  ? ` · ${gnss.latitude.toFixed(5)}, ${gnss.longitude.toFixed(5)}`
                  : ""}
              </span>
            </div>

            <form onSubmit={onSaveManualCoords} className="flex flex-wrap items-center gap-2">
              <input
                value={coordsInput}
                onChange={(e) => setCoordsInput(e.target.value)}
                placeholder="Manual lat, lon (e.g. 37.7749, -122.4194)"
                aria-label="Manual antenna latitude and longitude"
                className="og-input flex-1 font-mono"
              />
              <button
                type="submit"
                disabled={busy != null || !coordsInput.trim()}
                className="og-btn og-btn-sm shrink-0"
              >
                {busy === "manual" ? "Saving…" : "Save Coordinates"}
              </button>
            </form>
          </div>
        </StudioCard>

        <StudioCard
          title="Live Appliance Readiness"
          subtitle="Real-time verification across radio, data bearer, reachability & security"
          action={
            <button
              type="button"
              disabled={healthQ.isFetching || secQ.isFetching}
              onClick={() => {
                void healthQ.refetch();
                void secQ.refetch();
              }}
              className="og-btn og-btn-sm"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${healthQ.isFetching || secQ.isFetching ? "animate-spin" : ""}`} aria-hidden />
              Re-check
            </button>
          }
        >
          <div className="space-y-2">
            {readinessItems.map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-3 rounded-xl border border-rule bg-raised/60 px-3 py-2.5 text-xs"
                >
                  <div className="flex min-w-0 items-start gap-2.5">
                    <Icon className="mt-0.5 h-4 w-4 shrink-0 text-accent" aria-hidden />
                    <div className="min-w-0">
                      <div className="font-semibold text-ink">{item.label}</div>
                      <div className="truncate text-[11px] text-muted">{item.detail}</div>
                    </div>
                  </div>
                  <StatusPill tone={item.tone} dot mono className="shrink-0">
                    {item.status}
                  </StatusPill>
                </div>
              );
            })}
          </div>
        </StudioCard>
      </div>

      <div className="og-card flex flex-col items-start justify-between gap-4 p-5 sm:flex-row sm:items-center">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent-ink">
            <CheckCircle2 className="h-5 w-5" aria-hidden />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-ink">Ready for Flight Deck Telemetry</h3>
            <p className="mt-0.5 text-xs text-muted">
              Completing setup clears the first-boot marker on flash. You can re-run this wizard anytime from Vault &amp; OS.
            </p>
          </div>
        </div>
        <button
          type="button"
          disabled={finishing}
          onClick={onComplete}
          className="og-btn og-btn-primary shrink-0"
        >
          <Rocket className="h-4 w-4" aria-hidden />
          {finishing ? "Completing…" : "Complete Setup & Launch Flight Deck"}
        </button>
      </div>
    </div>
  );
}
