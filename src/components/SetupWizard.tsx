import { useEffect, useState } from "react";
import { Check } from "lucide-react";
import { ApiError, apiFetch } from "../lib/api";
import { ratLabel } from "../lib/link-verdict.ts";
import { markSetupDismissed, markSetupDone, passwordProblems, setupDismissed, setupDone } from "../lib/setup-state.ts";
import { TIER_LABEL, TIER_TONE, overallTier } from "../lib/signal.ts";
import { useLinkVerdict } from "../lib/use-link-verdict";
import { cn } from "../lib/utils";
import { hrefFor } from "../stores/route-store";
import { useToastStore } from "../stores/toast-store";
import { useUiStore } from "../stores/ui-store";
import { useWsStore } from "../stores/ws-store";
import { Button, Callout, KV, KVGrid, Modal, StateWord, type Tone } from "./ui";
import { SecretInput, StackField } from "../pages/admin/shared";

const STEPS = [
  { id: "password", label: "Password" },
  { id: "sim", label: "SIM and connection" },
  { id: "aim", label: "Antenna" },
] as const;

function Check3({ label, value, tone }: { label: string; value: string; tone: Tone }) {
  return (
    <KV label={label} text>
      <StateWord tone={tone}>{value}</StateWord>
    </KV>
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
  const pwReady = Boolean(current) && problems.length === 0;

  const footer = (primary: React.ReactNode) => (
    <div className="mt-6 flex flex-wrap items-center gap-2 border-t border-rule pt-4">
      <Button variant="ghost" onClick={finish} title="Close the guide. You can open it again from System, Preferences.">
        Skip the guide
      </Button>
      <span className="ml-auto flex flex-wrap gap-2">
        {step > 0 && <Button onClick={() => setStep(step - 1)}>Back</Button>}
        {primary}
      </span>
    </div>
  );

  return (
    <Modal open onClose={onClose} title="Setup guide" size="lg">
      <ol className="flex border-b border-rule" aria-label="Steps">
        {STEPS.map((s, i) => (
          <li key={s.id} className="min-w-0 flex-1" aria-current={i === step ? "step" : undefined}>
            <button
              type="button"
              onClick={() => setStep(i)}
              className={cn(
                "-mb-px flex min-h-[44px] w-full items-center gap-2 border-b-2 px-1 pb-2 pt-1 text-left",
                i === step ? "border-accent font-[550] text-ink" : "border-transparent text-muted hover:text-ink"
              )}
            >
              <span className={cn("qm-fig grid h-5 w-5 shrink-0 place-items-center rounded-[3px] border text-2xs", i < step ? "border-rule-strong text-good-ink" : i === step ? "border-ink bg-ink text-paper" : "border-rule-strong")} aria-hidden>
                {i < step ? <Check className="h-3 w-3" /> : i + 1}
              </span>
              <span className="min-w-0 truncate">
                <span className="qm-sr-only">
                  Step {i + 1} of {STEPS.length}
                  {i < step ? ", done" : ""}:{" "}
                </span>
                {s.label}
              </span>
            </button>
          </li>
        ))}
      </ol>

      {step === 0 && (
        <form onSubmit={savePassword} className="mt-5">
          <h3 className="font-semibold text-ink">Set your own password</h3>
          <p className="mt-1 max-w-prose text-xs text-muted">
            One password protects this console and SSH (the gateway&apos;s <span className="qm-fig">root</span> account). If it is still the one the gateway
            shipped with, anyone on the network can sign in. Change it now.
          </p>
          {pwChanged && (
            <Callout tone="good" role="status" className="mt-3" title="The password was changed in this session" />
          )}
          <div className="mt-4 max-w-sm space-y-4">
            <StackField label="Current password" htmlFor="qm-setup-cur">
              <SecretInput id="qm-setup-cur" className="w-full" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
            </StackField>
            <StackField label="New password" htmlFor="qm-setup-new" hint="At least 8 characters.">
              <SecretInput id="qm-setup-new" className="w-full" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
            </StackField>
            <StackField label="New password again" htmlFor="qm-setup-again" error={pwError || (next && confirm && problems.length > 0 ? problems[0] : undefined)}>
              <SecretInput id="qm-setup-again" className="w-full" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
            </StackField>
          </div>
          <p className="mt-3 max-w-prose text-xs text-muted">Changing it signs out every other browser and cancels all API tokens.</p>
          {footer(
            <>
              <Button onClick={() => setStep(1)}>Keep the current password</Button>
              <Button type="submit" variant="primary" disabled={!pwReady} loading={saving}>
                Change and continue
              </Button>
            </>
          )}
        </form>
      )}

      {step === 1 && (
        <div className="mt-5">
          <h3 className="font-semibold text-ink">Check the SIM and the connection</h3>
          <p className="mt-1 max-w-prose text-xs text-muted">Live readings from the modem. All five should be green before you rely on the gateway.</p>
          {!hydrated ? (
            <p role="status" className="mt-4 text-muted">
              Waiting for the first report from the modem…
            </p>
          ) : (
            <KVGrid className="mt-3 border-t border-rule">
              <Check3 label="SIM card" value={iccid ? `Found, ${iccid}` : "Not found"} tone={iccid ? "good" : "bad"} />
              <Check3 label="Network" value={registered ? [operator, ratLabel(serving?.rat)].filter(Boolean).join(", ") || "Registered" : "Not registered"} tone={registered ? "good" : "bad"} />
              <Check3 label="Access point (APN)" value={apn || "None"} tone={apn ? "good" : "muted"} />
              <Check3 label="Data session" value={verdict.session.value} tone={sessionOk ? "good" : "bad"} />
              <Check3 label="Internet" value={verdict.internet.value} tone={verdict.internet.tone === "jade" ? "good" : verdict.internet.tone === "crimson" ? "bad" : "muted"} />
            </KVGrid>
          )}
          {hydrated && !sessionOk && (
            <Callout
              tone="warn"
              className="mt-3"
              title={!iccid ? "No SIM was found" : !registered ? "The modem has not joined a network" : "Joined the network, but no data session"}
              action={
                iccid && registered ? (
                  <Button size="sm" onClick={() => leaveTo(hrefFor("/cellular", "profiles"))}>
                    Set the APN
                  </Button>
                ) : undefined
              }
            >
              {!iccid
                ? "Power the gateway off, take the SIM out and put it back in, then start again."
                : !registered
                  ? "Check that the antennas are attached and that the plan on the SIM is active."
                  : "This is usually the APN, the access point name of your carrier. Set the one your carrier gave you."}
            </Callout>
          )}
          {footer(
            <Button variant="primary" onClick={() => setStep(2)}>
              {sessionOk || !hydrated ? "Continue" : "Continue anyway"}
            </Button>
          )}
        </div>
      )}

      {step === 2 && (
        <div className="mt-5">
          <h3 className="font-semibold text-ink">Aim the antenna</h3>
          <p className="mt-1 max-w-prose text-xs text-muted">
            Optional, for external or directional antennas. Antenna aim shows the signal live and remembers the best reading while you turn the antenna, so
            you know where to stop.
          </p>
          <div className="mt-4 border-t border-rule pt-3" role="status">
            <div className="text-xs text-muted">Signal now (RSRP)</div>
            <div className="mt-1 flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <span className="qm-fig qm-fig-lg text-ink">
                {serving?.rsrp != null ? serving.rsrp : "—"}
                {serving?.rsrp != null && <span className="qm-unit"> dBm</span>}
              </span>
              <StateWord tone={tier ? TIER_TONE[tier] : "muted"}>{tier ? TIER_LABEL[tier] : "No signal"}</StateWord>
              {serving?.sinr != null && (
                <span className="text-xs text-muted">
                  Quality (SINR) <span className="qm-fig text-ink-2">{serving.sinr} dB</span>
                </span>
              )}
            </div>
          </div>
          {footer(
            <>
              <Button onClick={() => leaveTo(hrefFor("/cellular", "align"))}>Open antenna aim</Button>
              <Button variant="primary" onClick={finish}>
                Finish
              </Button>
            </>
          )}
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
      className="qm-callout qm-pop fixed inset-x-3 bottom-[calc(var(--qm-tabbar-h)+env(safe-area-inset-bottom)+12px)] z-40 mx-auto max-w-md flex-wrap !items-center lg:inset-x-auto lg:bottom-5 lg:right-5 lg:mx-0"
      data-tone="info"
    >
      <div className="min-w-0 flex-1">
        <div className="font-[550] text-ink">New gateway?</div>
        <div className="text-xs text-ink-2">A three-step guide covers the password, SIM and APN, and antenna aiming.</div>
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
