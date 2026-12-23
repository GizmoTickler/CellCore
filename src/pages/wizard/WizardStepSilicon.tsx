import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Cpu, ExternalLink, KeyRound, Radio, RefreshCw, ShieldCheck, Smartphone } from "lucide-react";
import { MetricTile, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner } from "@/components/ui";
import {
  applyCellularMode,
  getCellularCapabilities,
  getCellularMode,
  getDiagnosticsHealth,
  sendAtCommand,
} from "@/lib/api";
import { downloadEsimProfile, getEsimStatus } from "@/lib/api/esim";
import { NO_DATA } from "@/lib/format";
import { SimSwitchStrip } from "@/pages/dataplane/SimSwitchStrip";
import { useGatewayStore } from "@/stores/gateway-store";
import { navigate } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";

interface ModeResp {
  modePref?: string;
  simSlot?: number;
}

interface HealthResp {
  checks?: Array<{ label: string; ok: boolean; detail: string }>;
}

function formatVendor(vendor?: string, manufacturer?: string): string {
  const raw = (vendor || manufacturer || "").trim();
  if (!raw) return "Generic";
  const low = raw.toLowerCase();
  if (low.includes("quectel")) return "Quectel";
  if (low.includes("fibocom")) return "Fibocom";
  if (low === "generic") return "Generic";
  return raw;
}

export function WizardStepSilicon() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const setupRequired = useGatewayStore((s) => s.setupRequired);
  const completeSetup = useGatewayStore((s) => s.completeSetup);
  const closeWizard = useGatewayStore((s) => s.closeWizard);
  const modem = useWsStore((s) => s.modem);

  const [busy, setBusy] = useState<string | null>(null);
  const [pinExpanded, setPinExpanded] = useState(false);
  const [simPin, setSimPin] = useState("");
  const [slotAsked, setSlotAsked] = useState<1 | 2 | null>(null);
  const [lpaCode, setLpaCode] = useState("");
  const [lpaConfirm, setLpaConfirm] = useState("");

  const capsQ = useQuery({
    queryKey: ["cellular-capabilities"],
    queryFn: getCellularCapabilities,
    staleTime: 60_000,
  });

  const modeQ = useQuery({
    queryKey: ["cellular-mode"],
    queryFn: () => getCellularMode<ModeResp>(),
    retry: false,
  });

  const activeSlot: 1 | 2 = modeQ.data?.simSlot === 2 || modem?.identity?.simSlot === 2 ? 2 : 1;

  const esimQ = useQuery({
    queryKey: ["esim-status", null],
    queryFn: () => getEsimStatus(),
    retry: false,
  });

  const healthQ = useQuery({
    queryKey: ["diagnostics-health"],
    queryFn: () => getDiagnosticsHealth<HealthResp>(),
    retry: false,
  });

  const caps = capsQ.data;
  const vendor = formatVendor(caps?.vendor, caps?.manufacturer || modem?.identity?.manufacturer);
  const manufacturer = caps?.manufacturer || modem?.identity?.manufacturer || NO_DATA;
  const model = caps?.model || modem?.identity?.model || NO_DATA;
  const firmware = caps?.firmwareRev || modem?.identity?.revision || NO_DATA;
  const imei = caps?.imei || modem?.identity?.maskedImei || NO_DATA;
  const lteBandCount = caps?.supportedLteBands?.length ?? 0;
  const nrBandCount = caps?.supportedNr5gBands?.length ?? 0;

  const simHealthCheck = (healthQ.data?.checks ?? []).find((c) => c.label.toLowerCase().includes("sim"));
  const simReady = simHealthCheck ? simHealthCheck.ok : Boolean(modem?.identity?.maskedIccid || modem?.operator);
  const simStateLabel = simHealthCheck
    ? simHealthCheck.detail
    : simReady
      ? "SIM Ready"
      : "No Active SIM / Locked";

  const euiccPresent = Boolean(esimQ.data?.euiccPresent);
  const esimProfiles = esimQ.data?.profiles ?? [];

  async function onSwitchSlot(slot: 1 | 2) {
    if (slot === activeSlot || busy != null) return;
    setBusy(`slot-${slot}`);
    try {
      await applyCellularMode({ simSlot: slot });
      push(`Switched active SIM to Slot ${slot}`, "success");
      void qc.invalidateQueries({ queryKey: ["cellular-mode"] });
      void qc.invalidateQueries({ queryKey: ["esim-status"] });
      void qc.invalidateQueries({ queryKey: ["diagnostics-health"] });
    } catch (e) {
      push("SIM slot switch failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onUnlockPin(ev: FormEvent) {
    ev.preventDefault();
    const cleaned = simPin.trim();
    if (!/^\d{4,8}$/.test(cleaned)) {
      push("Invalid SIM PIN", "error", "Enter a 4 to 8 digit numeric SIM PIN.");
      return;
    }
    setBusy("pin");
    try {
      const res = await sendAtCommand(`AT+CPIN="${cleaned}"`, 10, true);
      if (res.status !== "success") {
        push("SIM PIN rejected", "error", res.response || "Modem returned an error.");
      } else {
        setSimPin("");
        setPinExpanded(false);
        push("SIM PIN accepted", "success", "Waiting for carrier registration.");
        void qc.invalidateQueries({ queryKey: ["diagnostics-health"] });
      }
    } catch (e) {
      push("SIM PIN unlock failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onOpenEsimManager() {
    if (busy != null) return;
    setBusy("esim-nav");
    try {
      if (setupRequired === true) {
        await completeSetup(false);
      }
      if (typeof window !== "undefined") {
        const url = new URL(window.location.href);
        if (url.searchParams.has("wizard")) {
          url.searchParams.delete("wizard");
          window.history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
        }
      }
      closeWizard();
      navigate("/network", "esim");
    } finally {
      setBusy(null);
    }
  }

  async function onInstallEsim(ev: FormEvent) {
    ev.preventDefault();
    const code = lpaCode.trim();
    if (!code || !euiccPresent || busy != null) return;
    setBusy("esim");
    try {
      const conf = lpaConfirm.trim();
      const res = await downloadEsimProfile({
        activationCode: code,
        ...(conf ? { confirmationCode: conf } : {}),
        slot: esimQ.data?.slot,
      });
      setLpaCode("");
      setLpaConfirm("");
      push("eSIM profile downloaded", "success", `It is on the card in slot ${res.slot}, still off. Turn it on in the eSIM manager.`);
      void qc.invalidateQueries({ queryKey: ["esim-status"] });
    } catch (e) {
      push("eSIM activation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4">
      <QueryErrorBanner title="Modem capability probe unavailable" error={capsQ.error} onRetry={() => void capsQ.refetch()} />

      <StudioCard
        title="Detected Cellular Silicon"
        subtitle="Vendor-neutral Qualcomm SDX75 / SDX72 / SDX65 capability & band discovery"
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <StatusPill tone={caps ? "accent" : "neutral"} dot mono>
              {vendor}
            </StatusPill>
            {caps?.supportsPdcMbn && <StatusPill tone="good" mono>QMI_PDC MBN</StatusPill>}
            {caps?.supportsAbSlots && <StatusPill tone="good" mono>A/B Slots</StatusPill>}
          </div>
        }
        action={
          <button
            type="button"
            disabled={capsQ.isFetching}
            onClick={() => {
              void capsQ.refetch();
              void modeQ.refetch();
              void esimQ.refetch();
              void healthQ.refetch();
            }}
            className="og-btn og-btn-sm"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${capsQ.isFetching ? "animate-spin" : ""}`} aria-hidden />
            Re-probe
          </button>
        }
      >
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
          <MetricTile label="Vendor" value={vendor} hint={manufacturer} />
          <MetricTile label="Model" value={model} mono />
          <MetricTile label="Firmware" value={firmware} mono />
          <MetricTile label="IMEI" value={imei} mono />
          <MetricTile
            label="LTE Bands"
            value={caps ? String(lteBandCount) : NO_DATA}
            hint={caps && lteBandCount > 0 ? "4G E-UTRA supported" : "Pending probe"}
            tone={lteBandCount > 0 ? "good" : "neutral"}
          />
          <MetricTile
            label="NR5G Bands"
            value={caps ? String(nrBandCount) : NO_DATA}
            hint={caps && nrBandCount > 0 ? "5G SA / NSA supported" : "Pending probe"}
            tone={nrBandCount > 0 ? "accent" : "neutral"}
          />
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-rule bg-fill/40 px-3 py-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-semibold text-ink-2">
            <Cpu className="h-3.5 w-3.5 text-accent" aria-hidden />
            Hardware Capabilities
          </span>
          <StatusPill tone={caps?.supportsPdcMbn ? "good" : "neutral"} mono>
            QMI_PDC: {caps?.supportsPdcMbn ? "Ready" : "Unavailable"}
          </StatusPill>
          <StatusPill tone={caps?.supportsAbSlots ? "good" : "neutral"} mono>
            A/B OTA: {caps?.supportsAbSlots ? "Supported" : "Single-slot"}
          </StatusPill>
          <StatusPill tone={caps?.supportsCellLock ? "good" : "neutral"} mono>
            Cell Lock: {caps?.supportsCellLock ? "Enabled" : "N/A"}
          </StatusPill>
          {caps?.atPort && (
            <StatusPill tone="neutral" mono>
              Control: {caps.atPort}
            </StatusPill>
          )}
        </div>
      </StudioCard>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <StudioCard
          title="Dual-SIM Slot & PIN State"
          subtitle="Select physical SIM tray slot or unlock a PIN-protected USIM"
          badge={
            <StatusPill tone={simReady ? "good" : "warn"} dot>
              {simStateLabel}
            </StatusPill>
          }
          action={
            <div className="inline-flex rounded-lg border border-rule bg-fill/60 p-0.5" role="group" aria-label="Active SIM slot">
              {([1, 2] as const).map((slot) => (
                <button
                  key={slot}
                  type="button"
                  disabled={busy != null}
                  aria-pressed={activeSlot === slot}
                  onClick={() => setSlotAsked(slot === activeSlot ? null : slot)}
                  className={`og-btn og-btn-sm ${activeSlot === slot ? "og-btn-primary" : "og-btn-ghost"}`}
                >
                  {busy === `slot-${slot}` ? "Switching…" : `Slot ${slot}`}
                </button>
              ))}
            </div>
          }
        >
          {slotAsked && (
            <div className="mb-3">
              <SimSwitchStrip
                slot={slotAsked}
                busy={busy != null}
                onConfirm={() => { setSlotAsked(null); void onSwitchSlot(slotAsked); }}
                onCancel={() => setSlotAsked(null)}
              />
            </div>
          )}
          <div className="grid grid-cols-2 gap-2.5">
            <MetricTile label="Active Slot" value={`Slot ${activeSlot}`} hint={`Mode: ${modeQ.data?.modePref || "AUTO"}`} mono />
            <MetricTile label="ICCID" value={modem?.identity?.maskedIccid || NO_DATA} hint={modem?.operator || "No carrier"} mono />
          </div>

          <div className="mt-3 rounded-xl border border-rule bg-raised/60 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-ink">
                <KeyRound className="h-3.5 w-3.5 text-accent" aria-hidden />
                SIM PIN Unlock
              </div>
              <button
                type="button"
                onClick={() => setPinExpanded((v) => !v)}
                className="og-btn og-btn-ghost og-btn-sm"
              >
                {pinExpanded || !simReady ? "Hide PIN Form" : "Enter SIM PIN"}
              </button>
            </div>
            {(pinExpanded || !simReady) && (
              <form onSubmit={onUnlockPin} className="mt-2.5 flex flex-wrap items-center gap-2">
                <input
                  type="password"
                  inputMode="numeric"
                  autoComplete="off"
                  maxLength={8}
                  value={simPin}
                  onChange={(e) => setSimPin(e.target.value.replace(/\D/g, ""))}
                  placeholder="4–8 digit SIM PIN"
                  aria-label="SIM PIN"
                  className="og-input flex-1 font-mono tabular"
                />
                <button
                  type="submit"
                  disabled={busy != null || simPin.length < 4}
                  className="og-btn og-btn-primary og-btn-sm shrink-0"
                >
                  {busy === "pin" ? "Unlocking…" : "Unlock SIM"}
                </button>
              </form>
            )}
            <p className="mt-2 text-muted">
              {simReady
                ? "SIM reports ready. Only enter a PIN if you switched to a PIN-locked card."
                : "Insert an active SIM, switch slots, or enter the SIM PIN above to register on the network."}
            </p>
          </div>
        </StudioCard>

        <StudioCard
          title="eSIM / eUICC Provisioning"
          subtitle="Native SGP.22 LPAd detection and quick SM-DP+ profile activation"
          badge={
            <StatusPill tone={euiccPresent ? "good" : "neutral"} dot mono>
              {esimQ.isPending ? "Probing…" : euiccPresent ? "eUICC Ready" : "No eUICC"}
            </StatusPill>
          }
          action={
            <button
              type="button"
              disabled={busy != null}
              onClick={() => void onOpenEsimManager()}
              className="og-btn og-btn-ghost og-btn-sm"
            >
              <ExternalLink className="h-3.5 w-3.5" aria-hidden />
              eSIM Manager
            </button>
          }
        >
          <div className="grid grid-cols-2 gap-2.5">
            <MetricTile label="eUICC EID" value={esimQ.data?.eid || NO_DATA} hint={`Slot ${esimQ.data?.slot ?? activeSlot}`} mono />
            <MetricTile
              label="Installed Profiles"
              value={String(esimProfiles.length)}
              hint={euiccPresent ? `SGP.22 SVN ${esimQ.data?.svn || "2.x"}` : esimQ.data?.reason || "No eUICC chip detected"}
              tone={euiccPresent ? "accent" : "neutral"}
            />
          </div>

          <form onSubmit={onInstallEsim} className="mt-3 space-y-2 rounded-xl border border-rule bg-raised/60 p-3 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-ink">
              <Smartphone className="h-3.5 w-3.5 text-accent" aria-hidden />
              Quick LPA Activation
            </div>
            <input
              value={lpaCode}
              onChange={(e) => setLpaCode(e.target.value)}
              placeholder="LPA:1$smdp.carrier.example$MATCHING-ID"
              aria-label="eSIM LPA activation code"
              disabled={!euiccPresent || busy != null}
              className="og-input font-mono"
            />
            <div className="flex flex-wrap items-center gap-2">
              <input
                value={lpaConfirm}
                onChange={(e) => setLpaConfirm(e.target.value)}
                placeholder="Confirmation code (optional)"
                aria-label="eSIM confirmation code"
                disabled={!euiccPresent || busy != null}
                className="og-input flex-1 font-mono"
              />
              <button
                type="submit"
                disabled={!euiccPresent || busy != null || !lpaCode.trim()}
                className="og-btn og-btn-primary og-btn-sm shrink-0"
              >
                {busy === "esim" ? "Downloading…" : "Download eSIM"}
              </button>
            </div>
            {!euiccPresent && (
              <p className="text-muted">
                {esimQ.data?.reason || "A removable eSIM card is needed to download a profile."}
              </p>
            )}
          </form>
        </StudioCard>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/40 px-3.5 py-2.5 text-xs text-ink-2">
        <span className="inline-flex items-center gap-1.5">
          <Radio className="h-3.5 w-3.5 text-accent" aria-hidden />
          Live RF state: <strong className="font-mono text-ink">{modem?.serving?.rat || "Searching"}</strong>
          {modem?.serving?.band ? ` · ${modem.serving.band}` : ""}
        </span>
        <span className="inline-flex items-center gap-1.5 text-muted">
          <ShieldCheck className="h-3.5 w-3.5 text-good-ink" aria-hidden />
          All discovery reads run over native AF_QIPCRTR with zero extra polling overhead.
        </span>
      </div>
    </div>
  );
}
