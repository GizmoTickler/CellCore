import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight, Check, Cpu, MapPin, Network, ShieldCheck, X } from "lucide-react";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { getCellularCapabilities } from "@/lib/api";
import { useGatewayStore } from "@/stores/gateway-store";
import { navigate } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import { WizardStepFinish } from "./WizardStepFinish";
import { WizardStepSecurity } from "./WizardStepSecurity";
import { WizardStepSilicon } from "./WizardStepSilicon";
import { WizardStepTopology } from "./WizardStepTopology";

const STEPS = [
  { id: "silicon", title: "Silicon & SIM", subtitle: "Modem, bands, Dual-SIM & eSIM", icon: Cpu },
  { id: "security", title: "Credentials & MFA", subtitle: "Password, SSH keys & TOTP QR", icon: ShieldCheck },
  { id: "topology", title: "Edge & Carrier", subtitle: "IPPT / NAT, MBN & APN", icon: Network },
  { id: "finish", title: "Location & Launch", subtitle: "GNSS origin & live readiness", icon: MapPin },
] as const;

function stripWizardQueryParam() {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  if (url.searchParams.has("wizard")) {
    url.searchParams.delete("wizard");
    window.history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
  }
}

export function SetupWizardView() {
  const [step, setStep] = useState(0);
  const [exiting, setExiting] = useState(false);

  const setupRequired = useGatewayStore((s) => s.setupRequired);
  const completeSetup = useGatewayStore((s) => s.completeSetup);
  const closeWizard = useGatewayStore((s) => s.closeWizard);
  const modem = useWsStore((s) => s.modem);
  const push = useToastStore((s) => s.push);

  const capsQ = useQuery({
    queryKey: ["cellular-capabilities"],
    queryFn: getCellularCapabilities,
    staleTime: 300_000,
    retry: false,
  });

  const vendor = capsQ.data?.manufacturer || modem?.identity?.manufacturer || "";
  const model = capsQ.data?.model || modem?.identity?.model || "Cellular Gateway";
  const hardwareLabel = vendor && !model.toLowerCase().includes(vendor.toLowerCase()) ? `${vendor} ${model}` : model;

  async function onSkipOrExit() {
    if (exiting) return;
    setExiting(true);
    try {
      if (setupRequired === true) {
        await completeSetup(false);
      }
      stripWizardQueryParam();
      closeWizard();
    } finally {
      setExiting(false);
    }
  }

  async function onComplete() {
    if (exiting) return;
    setExiting(true);
    try {
      const ok = await completeSetup(true);
      stripWizardQueryParam();
      closeWizard();
      navigate("/");
      push(
        ok ? "Setup complete" : "The gateway did not record that setup is done",
        ok ? "success" : "error",
        ok ? "Flight Deck telemetry is now active." : "The guide comes back at the next visit. Finish it again then."
      );
    } finally {
      setExiting(false);
    }
  }

  const current = STEPS[step];

  return (
    <div className="mx-auto max-w-[1200px] space-y-4 pb-6" data-testid="setup-wizard-view">
      {/* Header + 4-Step Progress Bar (crisp og-card, zero backdrop-filter) */}
      <section className="og-card p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="og-eyebrow text-accent">First-Boot Provisioning</span>
              <StatusPill tone="accent" mono>
                {hardwareLabel}
              </StatusPill>
            </div>
            <h1 data-route-heading tabIndex={-1} className="mt-1 text-lg font-semibold tracking-[-0.015em] text-ink sm:text-xl">
              Appliance Setup Wizard
            </h1>
            <p className="mt-0.5 text-xs text-muted">
              Step {step + 1} of {STEPS.length} — {current.title}: {current.subtitle}
            </p>
          </div>

          <button
            type="button"
            disabled={exiting}
            onClick={() => void onSkipOrExit()}
            className="og-btn og-btn-ghost og-btn-sm shrink-0"
          >
            <X className="h-3.5 w-3.5" aria-hidden />
            {setupRequired === true ? "Skip / Exit Setup" : "Exit Wizard"}
          </button>
        </div>

        {/* Interactive 4-Step Stepper */}
        <nav aria-label="Setup wizard steps" className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
          {STEPS.map((item, idx) => {
            const Icon = item.icon;
            const active = idx === step;
            const done = idx < step;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? "step" : undefined}
                onClick={() => setStep(idx)}
                className={`flex items-center gap-2.5 rounded-xl border px-3 py-2.5 text-left transition ${
                  active
                    ? "border-accent bg-accent-soft/25 text-ink"
                    : done
                      ? "border-good/35 bg-good-soft/30 text-ink hover:border-good/60"
                      : "border-rule bg-raised/50 text-muted hover:border-ink/25 hover:text-ink"
                }`}
              >
                <span
                  className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold tabular ${
                    active
                      ? "bg-accent text-on-accent"
                      : done
                        ? "bg-good text-white"
                        : "bg-fill text-ink-2"
                  }`}
                >
                  {done ? <Check className="h-3.5 w-3.5" aria-hidden /> : idx + 1}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1 truncate text-xs font-semibold text-ink">
                    <Icon className="hidden h-3 w-3 shrink-0 text-accent sm:inline" aria-hidden />
                    {item.title}
                  </span>
                  <span className="hidden truncate text-[11px] text-muted md:block">{item.subtitle}</span>
                </span>
              </button>
            );
          })}
        </nav>
      </section>

      {/* Active Step Body */}
      <div>
        {step === 0 && <WizardStepSilicon />}
        {step === 1 && <WizardStepSecurity />}
        {step === 2 && <WizardStepTopology />}
        {step === 3 && <WizardStepFinish finishing={exiting} onComplete={() => void onComplete()} />}
      </div>

      {/* Footer Stepper Controls */}
      <footer className="og-card flex items-center justify-between gap-3 px-4 py-3">
        <button
          type="button"
          disabled={step === 0 || exiting}
          onClick={() => setStep((s) => Math.max(0, s - 1))}
          className="og-btn og-btn-sm"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden />
          Back
        </button>

        <span className="text-xs font-medium text-muted tabular">
          Step {step + 1} / {STEPS.length}
        </span>

        {step < STEPS.length - 1 ? (
          <button
            type="button"
            disabled={exiting}
            onClick={() => setStep((s) => Math.min(STEPS.length - 1, s + 1))}
            className="og-btn og-btn-primary og-btn-sm"
          >
            Next: {STEPS[step + 1].title}
            <ArrowRight className="h-3.5 w-3.5" aria-hidden />
          </button>
        ) : (
          <button
            type="button"
            disabled={exiting}
            onClick={() => void onComplete()}
            className="og-btn og-btn-sm"
          >
            Finish &amp; Launch
            <ArrowRight className="h-3.5 w-3.5" aria-hidden />
          </button>
        )}
      </footer>
    </div>
  );
}
