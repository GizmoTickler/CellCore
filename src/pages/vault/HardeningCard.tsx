import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { applySecurityHarden } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { Callout, QueryErrorBanner } from "@/components/ui";
import { StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import type { SecurityAuditReport } from "@/types/system";
import { Disclosure, PhraseConfirm, str, useAction } from "./form";

/** What an opt-in action does, and the typed phrase for the ones that can cut off access. */
const OPT_IN: Record<string, { label: string; detail: string; phrase?: string; warning?: string }> = {
  wan_default_deny: {
    label: "Block all unsolicited cellular traffic",
    detail: "Drops everything the carrier side starts. Replies, needed ICMP and DHCPv6 still pass.",
    phrase: "BLOCK WAN",
    warning: "Blocks every inbound connection on the cellular side and reloads the firewall. Port forwards that rely on open ports can stop working.",
  },
  wan_default_deny_off: {
    label: "Block only SSH and web ports on the cellular side",
    detail: "Turns the full block off. Other services on this gateway become reachable from the carrier network.",
    phrase: "OPEN WAN",
    warning: "Turns off the default block. Only SSH, HTTP and HTTPS stay closed; anything else that listens on this gateway can be reached from the carrier network.",
  },
  dropbear_key_only: {
    label: "SSH keys only",
    detail: "Turns off SSH password sign-in. Refused while no key can open a shell.",
    phrase: "KEYS ONLY",
    warning: "Turns off SSH password sign-in. Anyone without an authorized key loses SSH access.",
  },
  lock_usb: {
    label: "Lock the USB port",
    detail: "Turns off USB networking, serial and ADB, also after a restart.",
    phrase: "LOCK USB",
    warning: "USB and ADB are the recovery path when the network or this console is unreachable. With USB locked, a gateway that stops answering may need the device opened or reflashed.",
  },
  unlock_usb: { label: "Unlock the USB port", detail: "Turns USB networking, serial and ADB back on." },
  regenerate_ssh_host_keys: {
    label: "Replace the SSH host keys",
    detail: "Creates new host keys and restarts SSH.",
    phrase: "NEW HOST KEYS",
    warning: "SSH clients that remember this gateway, including a router's failover watchdog, refuse to connect until their stored key is updated.",
  },
};

const TONE: Record<string, PillTone> = { pass: "good", fail: "bad", warn: "warn", unknown: "neutral" };
const WORD: Record<string, string> = { pass: "Pass", fail: "Fail", warn: "Warning", unknown: "Unknown" };

export function HardeningCard({ report, error, loading, onRetry }: { report?: SecurityAuditReport; error: unknown; loading: boolean; onRetry: () => void }) {
  const { act, busy } = useAction();
  const [confirming, setConfirming] = useState<string | null>(null);
  const [applied, setApplied] = useState<string[] | null>(null);
  const [left, setLeft] = useState<string[]>([]);

  const checks = report?.checks ?? [];
  const optIn = report?.optInActions ?? [];
  // "Harden all" never applies the opt-in actions, so they do not count as something left for it.
  const automatic = checks.filter((c) => c.status !== "pass" && c.fixAction && !optIn.includes(c.fixAction));
  const offered = optIn.flatMap((a) => (a === "wan_default_deny" ? [a, "wan_default_deny_off"] : [a]));

  const run = (action: string, label: string) =>
    void act(
      action,
      async () => {
        const res = await applySecurityHarden({ action });
        setApplied(Array.isArray(res.actions) ? res.actions.map((a) => str(a)) : []);
        // The gateway checks itself again afterwards: what it still finds was not fixed.
        const now = res.audit as SecurityAuditReport | undefined;
        setLeft((now?.checks ?? []).filter((c) => c.status !== "pass" && (action === "harden_all" ? c.fixAction && !optIn.includes(c.fixAction) : c.fixAction === action)).map((c) => c.title));
      },
      { ok: `${label}: applied`, fail: `${label} failed`, keys: [["security-audit"], ["sys-internals"], ["system-usb-gadget"], ["ow-acc"], ["dataplane-firewall"]] }
    ).then(() => setConfirming(null));

  const confirmBox = (action: string, where: string) => {
    const o = OPT_IN[action];
    return confirming === `${where}:${action}` && o?.phrase ? (
      <PhraseConfirm phrase={o.phrase} label={o.warning ?? o.detail} confirmLabel={o.label} busy={busy === action} onCancel={() => setConfirming(null)} onConfirm={() => run(action, o.label)} />
    ) : null;
  };
  const ask = (action: string, where: string, label: string) => (OPT_IN[action]?.phrase ? setConfirming(`${where}:${action}`) : run(action, label));

  return (
    <StudioCard
      title="Appliance Hardening Posture"
      subtitle="Checks of HTTPS, sign-in, SSH, the firewall, USB and stored secrets"
      badge={
        <StatusPill tone={!report ? "neutral" : report.scorePct === 100 ? "good" : report.scorePct >= 75 ? "warn" : "bad"} dot>
          <span className="tabular">{report ? `${report.passed}/${report.total} (${report.scorePct}%)` : NO_DATA}</span>
        </StatusPill>
      }
      action={
        <button type="button" disabled={busy != null || automatic.length === 0} onClick={() => run("harden_all", "Recommended fixes")} className="og-btn og-btn-primary og-btn-sm">
          <ShieldCheck className="h-3.5 w-3.5" aria-hidden />
          {busy === "harden_all" ? "Applying…" : automatic.length === 0 && report ? "Nothing to fix" : "Apply recommended fixes"}
        </button>
      }
    >
      <QueryErrorBanner title="Security checks unavailable" error={error} onRetry={onRetry} className="mb-3" />
      {applied && (
        <Callout tone={left.length ? "warn" : "good"} role="status" className="mb-3" title={left.length ? `Still not right: ${left.join(", ")}` : "Applied"} action={<button type="button" onClick={() => setApplied(null)} className="og-btn og-btn-sm">Dismiss</button>}>
          {applied.length ? applied.map((a) => <div key={a}>{a}</div>) : "The gateway reported no change."}
        </Callout>
      )}
      <div className="grid min-h-[260px] grid-cols-1 gap-2 sm:grid-cols-2">
        {loading && checks.length === 0
          ? Array.from({ length: 8 }).map((_, i) => <div key={i} className="h-[62px] rounded-xl border border-rule bg-raised/40" aria-hidden />)
          : checks.map((c) => {
              const fix = c.fixAction;
              // The USB check always passes: it is a choice, so its action stays available.
              const showFix = fix && (c.status !== "pass" || c.id === "usb_lockdown");
              const label = c.id === "usb_lockdown" ? (fix === "unlock_usb" ? "Unlock" : "Lock") : "Fix";
              return (
                <div key={c.id} className="space-y-2 rounded-xl border border-rule bg-raised/60 p-2.5 text-xs">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <StatusPill tone={TONE[c.status] ?? "neutral"}>{WORD[c.status] ?? c.status}</StatusPill>
                        <span className="min-w-0 break-words font-semibold text-ink">{c.title}</span>
                      </div>
                      <p className="mt-1 break-words text-[11px] text-muted">{c.detail}</p>
                    </div>
                    {showFix && (
                      <button type="button" disabled={busy != null} aria-label={`${label}: ${c.title}`} onClick={() => ask(fix, "check", c.title)} className="og-btn og-btn-sm shrink-0">
                        {busy === fix ? "Applying…" : label}
                      </button>
                    )}
                  </div>
                  {fix && confirmBox(fix, "check")}
                </div>
              );
            })}
      </div>
      {offered.length > 0 && (
        <div className="mt-3">
          <Disclosure title="Optional protections" note="Never applied automatically">
            {offered.map((a) => {
              const o = OPT_IN[a] ?? { label: a.replaceAll("_", " "), detail: "" };
              return (
                <div key={a} className="space-y-2">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="font-semibold text-ink">{o.label}</div>
                      <p className="text-[11px] text-muted">{o.detail}</p>
                    </div>
                    <button type="button" disabled={busy != null} aria-label={`Apply: ${o.label}`} onClick={() => ask(a, "opt", o.label)} className="og-btn og-btn-sm shrink-0">
                      {busy === a ? "Applying…" : "Apply"}
                    </button>
                  </div>
                  {confirmBox(a, "opt")}
                </div>
              );
            })}
          </Disclosure>
        </div>
      )}
    </StudioCard>
  );
}
