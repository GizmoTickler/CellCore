import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, RefreshCw, XCircle } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { cn } from "../../lib/utils";
import { useToastStore } from "../../stores/toast-store";
import { Button, Card, CardHeader, Skeleton, StateWord, Tag } from "../../components/ui";
import { ConfirmDialog, LoadError, errText } from "../admin/shared";

interface SecurityCheck {
  id: string;
  title: string;
  status: "pass" | "warn" | "fail";
  detail: string;
  fixAction?: string | null;
}

interface SecurityAuditReport {
  scorePct: number;
  passed: number;
  total: number;
  checks: SecurityCheck[];
  /** Fix actions "Harden Recommended" never applies (absent on older daemons). */
  optInActions?: string[];
}

/** Used when the daemon does not report `optInActions`. */
const DEFAULT_OPT_IN_ACTIONS = ["wan_default_deny", "dropbear_key_only", "lock_usb", "unlock_usb"];

/** Actions that can cut off access to the gateway and are confirmed before they run. */
const CONFIRM_ACTIONS: Record<string, { title: string; body: string; confirmLabel: string }> = {
  wan_default_deny: {
    title: "Block everything inbound from the cellular side?",
    body: "All unsolicited inbound traffic on the cellular interface will be dropped and the firewall is reloaded now. Anything that reaches this gateway from the carrier side (remote management, port forwards, IP Passthrough services) stops working, and connections running over the cellular WAN can be interrupted by the reload.",
    confirmLabel: "Block inbound traffic",
  },
  dropbear_key_only: {
    title: "Turn off SSH passwords?",
    body: "SSH then accepts only the keys listed under Admin, Access. Anyone or anything that signs in over SSH with the password (scripts, a failover watchdog, you on another computer) is refused until it uses a key. This console keeps using the password.",
    confirmLabel: "Turn off SSH passwords",
  },
  lock_usb: {
    title: "Lock the USB port?",
    body: "The USB port stops offering a network or a serial console to a computer plugged into it. If USB is how you reach the gateway when the network is down, keep it unlocked.",
    confirmLabel: "Lock the USB port",
  },
};

/**
 * Checks the daemon cannot fix by itself but that a view of this console can: where to go, and
 * the label of the link. Shown only while the check does not pass.
 */
const FIX_ELSEWHERE: Record<string, { label: string; target: string }> = {
  tls_key: { label: "Request an ECDSA certificate", target: "qm-sec-cert" },
  root_hash: { label: "Change the password", target: "qm-sec-pw" },
};

function goTo(id: string) {
  const el = document.getElementById(id);
  if (!el) return;
  el.scrollIntoView({ block: "start" });
  const field = el.closest("section")?.querySelector<HTMLElement>("input, select, button");
  field?.focus({ preventScroll: true });
}

interface AuditResp {
  status: string;
  audit: SecurityAuditReport;
}

const KEY = ["security-audit"];

function actionLabel(action: string): string {
  switch (action) {
    case "dropbear_lan_only":
      return "Limit SSH to the LAN";
    case "wan_default_deny":
      return "Block inbound traffic";
    case "wan_default_deny_off":
      return "Allow inbound traffic";
    case "dropbear_key_only":
      return "Turn off SSH passwords";
    case "apply_sysctls":
      return "Apply kernel settings";
    case "fix_perms":
      return "Fix file permissions";
    case "lock_usb":
      return "Lock the USB port";
    case "unlock_usb":
      return "Unlock the USB port";
    default:
      return "Fix";
  }
}

const STATUS = {
  pass: { Icon: CheckCircle2, ink: "text-good-ink", word: "Passes" },
  warn: { Icon: AlertTriangle, ink: "text-warn-ink", word: "Needs attention" },
  fail: { Icon: XCircle, ink: "text-bad-ink", word: "Fails" },
} as const;

/** How many checks `cellctl security audit` reports today; sizes the loading placeholder only. */
const EXPECTED_CHECKS = 12;

export function SecurityPostureCard() {
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [confirmAction, setConfirmAction] = useState<string | null>(null);

  const q = useQuery({
    queryKey: KEY,
    queryFn: () => apiFetch<AuditResp>("/api/v1/security/audit"),
    staleTime: 20_000,
  });

  async function runHarden(action: string) {
    setBusyAction(action);
    try {
      const res = await apiFetch<{ actions?: string[]; audit?: SecurityAuditReport }>("/api/v1/security/harden", {
        method: "POST",
        body: JSON.stringify({ action }),
      });
      toast("Security setting applied", "success", res.actions?.join(" · "));
      if (res.audit) {
        qc.setQueryData(KEY, { status: "ok", audit: res.audit });
      } else {
        await qc.invalidateQueries({ queryKey: KEY });
      }
    } catch (e) {
      toast("Couldn't apply the security setting", "error", errText(e));
    } finally {
      setBusyAction(null);
    }
  }

  const audit = q.data?.audit;
  // Only what "Fix the safe ones" (harden_all) actually applies counts; opt-in
  // actions keep their own per-row button.
  const optIn = audit?.optInActions ?? DEFAULT_OPT_IN_ACTIONS;
  const hasAutoFixable = Boolean(audit?.checks.some((c) => c.status !== "pass" && c.fixAction && !optIn.includes(c.fixAction)));
  const pendingConfirm = confirmAction ? CONFIRM_ACTIONS[confirmAction] : undefined;
  const open = audit ? audit.total - audit.passed : 0;
  // Opt-in fixes that would apply to a check that does not pass: named, so "Fix the safe ones"
  // does not read as "fix everything".
  const optInOpen = audit ? [...new Set(audit.checks.filter((c) => c.status !== "pass" && c.fixAction && optIn.includes(c.fixAction)).map((c) => actionLabel(c.fixAction!)))] : [];
  // What needs attention first; passing checks follow in the daemon's order.
  const checks = audit ? [...audit.checks].sort((a, b) => Number(a.status === "pass") - Number(b.status === "pass")) : [];

  return (
    <Card>
      <CardHeader
        title="Security check"
        subtitle="What the gateway exposes and how it is locked down: SSH, the firewall on the cellular side, the USB port, HTTPS, kernel settings and the encryption on the radio link."
        action={
          <>
            {hasAutoFixable && (
              <Button size="sm" variant="primary" disabled={busyAction !== null} loading={busyAction === "harden_all"} onClick={() => void runHarden("harden_all")}>
                Fix the safe ones
              </Button>
            )}
            <Button size="sm" variant="ghost" disabled={q.isFetching} onClick={() => void q.refetch()}>
              <RefreshCw className={cn("h-3.5 w-3.5", q.isFetching && "animate-spin")} aria-hidden />
              Check again
            </Button>
          </>
        }
      />

      {q.error && !audit ? (
        <LoadError title="Couldn't run the security check" error={q.error} onRetry={() => void q.refetch()} />
      ) : !audit ? (
        // Shaped like the loaded list (summary line, one row per check the daemon runs, the shell
        // hint) so the cards below do not jump when the audit arrives.
        <div aria-busy="true">
          <Skeleton className="h-[22px] w-56" />
          <ul className="mt-3 border-t border-rule-strong" aria-hidden>
            {Array.from({ length: EXPECTED_CHECKS }, (_, i) => (
              <li key={i} className="border-b border-rule py-2.5 last:border-b-0">
                <Skeleton className="h-5 w-48 max-w-full" />
                <Skeleton className="mt-0.5 h-4 w-3/4" />
              </li>
            ))}
          </ul>
          <Skeleton className="mt-3 h-4 w-64 max-w-full" />
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <StateWord tone={open === 0 ? "good" : audit.scorePct >= 70 ? "warn" : "bad"} className="text-md">
              {open === 0 ? "Every check passes" : `${open} of ${audit.total} ${open === 1 ? "check needs" : "checks need"} attention`}
            </StateWord>
            <span className="text-xs text-muted">
              <span className="qm-fig">
                {audit.passed} of {audit.total}
              </span>{" "}
              pass
            </span>
          </div>
          {hasAutoFixable && optInOpen.length > 0 && (
            <p className="mt-1 max-w-prose text-xs text-muted">
              Fix the safe ones leaves out the opt-in fixes ({optInOpen.join(", ")}): they change how you reach the gateway, so each runs only from its own row.
            </p>
          )}
          <ul className="mt-3 border-t border-rule-strong">
            {checks.map((c) => {
              const s = STATUS[c.status];
              const isOptIn = Boolean(c.fixAction && optIn.includes(c.fixAction));
              const elsewhere = c.status !== "pass" && !c.fixAction ? FIX_ELSEWHERE[c.id] : undefined;
              return (
                <li key={c.id} className="flex flex-wrap items-start gap-x-4 gap-y-2 border-b border-rule py-2.5 last:border-b-0">
                  <s.Icon className={cn("mt-0.5 h-4 w-4 shrink-0", s.ink)} aria-hidden />
                  <div className="min-w-0 flex-1 basis-56">
                    <div className="font-[550] text-ink">
                      {c.title}
                      <span className={cn("ml-2 text-xs font-normal", s.ink)}>{s.word}</span>
                      {isOptIn && c.status !== "pass" && <Tag className="ml-2 align-[1px]">Opt-in</Tag>}
                    </div>
                    <div className="mt-0.5 break-words text-xs text-muted">{c.detail}</div>
                  </div>
                  {c.fixAction && (
                    <Button
                      size="sm"
                      variant={c.status === "pass" ? "ghost" : "secondary"}
                      className="ml-8 shrink-0 sm:ml-0"
                      disabled={busyAction !== null}
                      loading={busyAction === c.fixAction}
                      onClick={() => (CONFIRM_ACTIONS[c.fixAction!] ? setConfirmAction(c.fixAction!) : void runHarden(c.fixAction!))}
                    >
                      {actionLabel(c.fixAction)}
                    </Button>
                  )}
                  {elsewhere && (
                    <Button size="sm" variant="secondary" className="ml-8 shrink-0 sm:ml-0" onClick={() => goTo(elsewhere.target)}>
                      {elsewhere.label}
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
          <p className="mt-3 text-xs text-muted">
            The same check from a shell: <span className="qm-fig text-ink-2">cellctl security audit</span>
          </p>
        </>
      )}
      <ConfirmDialog
        open={pendingConfirm !== undefined}
        title={pendingConfirm?.title ?? ""}
        confirmLabel={pendingConfirm?.confirmLabel ?? "Apply"}
        busy={busyAction !== null}
        onConfirm={() => {
          const action = confirmAction;
          setConfirmAction(null);
          if (action) void runHarden(action);
        }}
        onClose={() => setConfirmAction(null)}
      >
        <p>{pendingConfirm?.body}</p>
      </ConfirmDialog>
    </Card>
  );
}
