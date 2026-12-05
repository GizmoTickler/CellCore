import { useEffect, useState } from "react";
import { Check, Compass, KeyRound, Radio } from "lucide-react";
import { ApiError, apiFetch } from "../lib/api";
import { ratLabel } from "../lib/link-verdict.ts";
import { markSetupDismissed, markSetupDone, passwordProblems, setupDismissed, setupDone } from "../lib/setup-state.ts";
import { TIER_LABEL, overallTier } from "../lib/signal.ts";
import { useLinkVerdict } from "../lib/use-link-verdict";
import { cn } from "../lib/utils";
import { hrefFor } from "../stores/route-store";
import { useToastStore } from "../stores/toast-store";
import { useUiStore } from "../stores/ui-store";
import { useWsStore } from "../stores/ws-store";
import { Button, Input, Modal } from "./ui";

const STEPS = [
  { id: "password", label: "Password", icon: KeyRound },
  { id: "sim", label: "SIM & APN", icon: Radio },
  { id: "aim", label: "Antenna", icon: Compass },
] as const;

function Row({ label, value, ok }: { label: string; value: string; ok: boolean | null }) {
  return (
    <div className="flex items-center justify-between gap-3 py-2.5">
      <dt className="text-[13px] text-ink-2">{label}</dt>
      <dd className={cn("flex items-center gap-1.5 text-[13px] font-semibold qm-tabular text-right", ok === false ? "text-crimson-ink" : "text-ink")}>
        {ok === true && <Check className="h-3.5 w-3.5 text-jade-ink" aria-hidden />}
        {value}
      </dd>
    </div>
  );
}

/**
 * First-run guide: set the administrator password, confirm the SIM and data session, and
 * optionally aim the antenna. Runs after sign-in and uses the same endpoints as the full views;
 * every step can be skipped and the guide can be reopened from Preferences or the command palette.
 */
export default function SetupWizard({ onClose }: { onClose: () => void }) {
  const [step, setStep] = useState(0);
  const toast = useToastStore((s) => s.push);

  // Step 1
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [saving, setSaving] = useState(false);
  const [pwError, setPwError] = useState("");
  const [pwChanged, setPwChanged] = useState(false);
  const problems = passwordProblems(next, confirm, current);

  // Steps 2 and 3
  const verdict = useLinkVerdict();
  const hydrated = useWsStore((s) => s.hydrated);
  const iccid = useWsStore((s) => s.modem?.identity?.maskedIccid || "");
  const operator = useWsStore((s) => s.modem?.operator || "");
  const apn = useWsStore((s) => s.modem?.bearers?.[0]?.apn || "");
  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const tier = overallTier(serving?.rsrp, serving?.sinr);

  function finish() {
    markSetupDone();
    onClose();
  }

  function leaveTo(href: string) {
    markSetupDone();
    onClose();
    window.location.hash = href;
  }

  async function savePassword(e: React.FormEvent) {
    e.preventDefault();
    if (!current || problems.length > 0) {
      setPwError(!current ? "Enter the current password." : problems[0]);
      return;
    }
    setSaving(true);
    setPwError("");
    try {
      await apiFetch("/api/v1/system/password", { method: "POST", body: JSON.stringify({ currentPassword: current, newPassword: next }) });
      setCurrent("");
      setNext("");
      setConfirm("");
      setPwChanged(true);
      toast("Administrator password changed", "success", "Other sessions and all API tokens were signed out.");
      setStep(1);
    } catch (err) {
      setPwError(err instanceof ApiError || err instanceof Error ? err.message : "The password was not changed.");
    } finally {
      setSaving(false);
    }
  }

  const sessionOk = verdict.session.tone === "jade";
  const registered = verdict.path.value !== "No cell";

  return (
    <Modal open onClose={onClose} title="Setup guide">
      <ol className="flex items-center gap-2" aria-label="Steps">
        {STEPS.map((s, i) => {
          const Icon = s.icon;
          return (
            <li key={s.id} className="flex-1" aria-current={i === step ? "step" : undefined}>
              <button
                type="button"
                onClick={() => setStep(i)}
                className={cn(
                  "qm-touch flex w-full items-center justify-center gap-1.5 rounded-full border px-2 py-1.5 text-[12px] font-bold transition-colors cursor-pointer",
                  i === step ? "border-ember bg-ember-soft text-ember-ink" : i < step ? "border-line text-jade-ink" : "border-line text-muted"
                )}
              >
                {i < step ? <Check className="h-3.5 w-3.5" aria-hidden /> : <Icon className="h-3.5 w-3.5" aria-hidden />}
                <span>
                  <span className="qm-sr-only">Step {i + 1} of {STEPS.length}: </span>
                  {s.label}
                </span>
              </button>
            </li>
          );
        })}
      </ol>

      {step === 0 && (
        <form onSubmit={savePassword} className="mt-5 space-y-3.5">
          <p>
            The console and SSH share one administrator password (the gateway&apos;s <span className="font-mono text-[12.5px]">root</span> account). If it is
            still the one the gateway shipped with, change it now.
          </p>
          {pwChanged && (
            <p role="status" className="rounded-xl bg-jade-soft px-3.5 py-2.5 text-[13px] font-medium text-jade-ink">
              Password changed in this session.
            </p>
          )}
          <label className="block">
            <span className="mb-1 block text-[12.5px] font-semibold text-ink-2">Current password</span>
            <Input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
          </label>
          <label className="block">
            <span className="mb-1 block text-[12.5px] font-semibold text-ink-2">New password</span>
            <Input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} aria-describedby="qm-setup-pw-rules" />
          </label>
          <label className="block">
            <span className="mb-1 block text-[12.5px] font-semibold text-ink-2">New password again</span>
            <Input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          </label>
          <p id="qm-setup-pw-rules" className="text-[12px] text-muted">
            At least 8 characters. Changing it signs out other sessions and revokes all API tokens.
          </p>
          {(pwError || (next && problems.length > 0)) && (
            <p role="alert" className="rounded-xl bg-crimson-soft px-3.5 py-2.5 text-[13px] font-medium text-crimson-ink">
              {pwError || problems[0]}
            </p>
          )}
          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <Button variant="secondary" onClick={() => setStep(1)}>
              Keep the current password
            </Button>
            <Button type="submit" variant="primary" disabled={saving || !current || problems.length > 0}>
              {saving ? "Changing…" : "Change password"}
            </Button>
          </div>
        </form>
      )}

      {step === 1 && (
        <div className="mt-5 space-y-3.5">
          <p>Check that the gateway sees the SIM and has a data session. These are live readings from the modem.</p>
          {!hydrated ? (
            <p role="status" className="text-muted">
              Waiting for the first report from the modem…
            </p>
          ) : (
            <dl className="divide-y divide-line rounded-2xl border border-line px-3.5">
              <Row label="SIM card" value={iccid ? `Detected (${iccid})` : "Not detected"} ok={iccid ? true : false} />
              <Row label="Network" value={registered ? [operator, ratLabel(serving?.rat)].filter(Boolean).join(" · ") : "Not registered"} ok={registered ? true : false} />
              <Row label="APN in use" value={apn || "None"} ok={apn ? true : null} />
              <Row label="Data session" value={verdict.session.value} ok={sessionOk ? true : false} />
              <Row label="Internet" value={verdict.internet.value} ok={verdict.internet.tone === "jade" ? true : verdict.internet.tone === "crimson" ? false : null} />
            </dl>
          )}
          {hydrated && !sessionOk && (
            <p className="rounded-xl bg-saffron-soft px-3.5 py-2.5 text-[13px] text-saffron-ink">
              {!iccid
                ? "No SIM was found. Power the gateway off, reseat the SIM and try again."
                : !registered
                  ? "The SIM is present but the modem has not registered. Check the antennas and that the plan is active."
                  : "The modem is registered but has no data session. This is usually the APN: set the one your carrier gave you."}
            </p>
          )}
          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <Button variant="secondary" onClick={() => leaveTo(hrefFor("/cellular", "profiles"))}>
              Change SIM or APN settings
            </Button>
            <Button variant="primary" onClick={() => setStep(2)}>
              {sessionOk ? "Looks right, continue" : "Continue anyway"}
            </Button>
          </div>
        </div>
      )}

      {step === 2 && (
        <div className="mt-5 space-y-3.5">
          <p>
            Optional. If the gateway has external or directional antennas, Antenna Aim shows the signal live with a peak hold while you turn them, so you
            can stop at the best position.
          </p>
          <div className="rounded-2xl border border-line bg-sunk px-4 py-3.5" role="status">
            <div className="qm-eyebrow">Signal right now</div>
            <div className="mt-1 text-[1.5rem] font-bold text-ink qm-tabular">{serving?.rsrp != null ? `${serving.rsrp} dBm` : "No reading"}</div>
            <div className="text-[12.5px] text-muted qm-tabular">
              {tier ? `${TIER_LABEL[tier]} signal` : "The modem reports no signal"}
              {serving?.sinr != null ? ` · SINR ${serving.sinr} dB` : ""}
            </div>
          </div>
          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <Button variant="secondary" onClick={() => leaveTo(hrefFor("/cellular", "align"))}>
              Open Antenna Aim
            </Button>
            <Button variant="primary" onClick={finish}>
              Finish
            </Button>
          </div>
        </div>
      )}
    </Modal>
  );
}

/**
 * A one-time, dismissible pointer to the guide for a browser that has not seen it. It never blocks
 * the console. If the gateway says setup is required (a field newer daemons may add), the guide
 * opens directly instead.
 */
export function SetupPrompt() {
  const openSetup = useUiStore((s) => s.openSetup);
  const setupOpen = useUiStore((s) => s.setupOpen);
  const required = useWsStore((s) => Boolean((s.settings as { setupRequired?: boolean } | null)?.setupRequired));
  const [hidden, setHidden] = useState(() => setupDone() || setupDismissed());

  useEffect(() => {
    if (required && !setupDone()) openSetup();
  }, [required, openSetup]);

  useEffect(() => {
    if (setupOpen) setHidden(true);
  }, [setupOpen]);

  if (hidden || setupOpen) return null;
  return (
    <aside
      aria-label="Setup guide"
      className="qm-card qm-dialog fixed inset-x-3 bottom-[calc(5rem+env(safe-area-inset-bottom))] z-40 mx-auto flex max-w-md flex-wrap items-center gap-3 p-3.5 shadow-[var(--qm-shadow-pop)] lg:inset-x-auto lg:bottom-5 lg:left-5 lg:mx-0"
    >
      <div className="min-w-0 flex-1">
        <div className="text-[13.5px] font-semibold text-ink">New gateway?</div>
        <div className="text-[12.5px] text-muted">A three-step guide covers the password, SIM and APN, and antenna aiming.</div>
      </div>
      <div className="flex gap-2">
        <Button
          variant="ghost"
          size="sm"
          onClick={() => {
            markSetupDismissed();
            setHidden(true);
          }}
        >
          Not now
        </Button>
        <Button variant="primary" size="sm" onClick={openSetup}>
          Start
        </Button>
      </div>
    </aside>
  );
}
