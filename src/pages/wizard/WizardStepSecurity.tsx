import { useMemo, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Circle, KeyRound, Lock, ShieldCheck, Smartphone, Terminal } from "lucide-react";
import { StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { CopyButton, QueryErrorBanner, Switch } from "@/components/ui";
import {
  addAdminSshKey,
  changePassword,
  getAdminAccess,
  getTotpStatus,
  saveAdminDropbear,
  setupTotp,
  verifyTotp,
  type TotpSetupResponse,
} from "@/lib/api";
import { qrToSvgPath } from "@/lib/qr-svg";
import { passwordProblems } from "@/lib/setup-state";
import { useToastStore } from "@/stores/toast-store";

export function WizardStepSecurity() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [busy, setBusy] = useState<string | null>(null);

  // Password state
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [pwSaved, setPwSaved] = useState(false);
  const [pwWarning, setPwWarning] = useState("");

  // SSH state
  const [sshKey, setSshKey] = useState("");

  // TOTP state
  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [totpCode, setTotpCode] = useState("");

  const accQ = useQuery({ queryKey: ["ow-acc"], queryFn: () => getAdminAccess(), retry: false });
  const totpQ = useQuery({ queryKey: ["totp-status"], queryFn: getTotpStatus, retry: false });

  const pwIssues = passwordProblems(newPw, confirmPw, currentPw);
  const pwRules = [
    { label: "At least 8 characters", ok: newPw.length >= 8 },
    { label: "Confirmation matches new password", ok: newPw.length > 0 && newPw === confirmPw },
    { label: "Different from current password", ok: newPw.length > 0 && (!currentPw || newPw !== currentPw) },
  ];

  const primarySsh = accQ.data?.instances?.[0] ?? null;
  const sshKeys = accQ.data?.keys ?? [];
  const shellKeys = accQ.data?.shellKeys ?? 0;
  const keyOnly = Boolean(primarySsh && !(primarySsh.passwordAuth && primarySsh.rootPasswordAuth));
  const interfaces = [...new Set(["lan", primarySsh?.interface, ...(accQ.data?.interfaces ?? [])].filter((x): x is string => Boolean(x)))];

  const qrData = useMemo(() => {
    if (!totpSetup?.otpauthUri) return null;
    try {
      return qrToSvgPath(totpSetup.otpauthUri, "M", 4);
    } catch {
      return null;
    }
  }, [totpSetup]);

  async function onChangePassword(ev: FormEvent) {
    ev.preventDefault();
    if (!currentPw || pwIssues.length > 0 || busy != null) return;
    setBusy("pw");
    try {
      const res = await changePassword({ currentPassword: currentPw, newPassword: newPw });
      const revoked = res.revokedTokens ?? 0;
      setPwWarning(res.warning ?? "");
      setCurrentPw("");
      setNewPw("");
      setConfirmPw("");
      setPwSaved(true);
      push("Administrator and root password changed", "success", revoked > 0 ? `${revoked} API token${revoked === 1 ? " was" : "s were"} revoked.` : undefined);
      void qc.invalidateQueries({ queryKey: ["security-audit"] });
    } catch (e) {
      push("Password update failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onAddSshKey(ev: FormEvent) {
    ev.preventDefault();
    const cleaned = sshKey.trim();
    if (!cleaned || busy != null) return;
    setBusy("ssh-add");
    try {
      await addAdminSshKey({ key: cleaned });
      setSshKey("");
      push("SSH public key authorized", "success");
      void qc.invalidateQueries({ queryKey: ["ow-acc"] });
      void qc.invalidateQueries({ queryKey: ["security-audit"] });
    } catch (e) {
      push("Failed to add SSH key", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onSaveSsh(next: { keyOnly?: boolean; interface?: string }) {
    if (!primarySsh || busy != null) return;
    const passwords = !(next.keyOnly ?? keyOnly);
    setBusy("ssh-lock");
    try {
      await saveAdminDropbear({
        id: primarySsh.id,
        port: String(primarySsh.port),
        passwordAuth: next.keyOnly == null ? primarySsh.passwordAuth : passwords,
        rootPasswordAuth: next.keyOnly == null ? primarySsh.rootPasswordAuth : passwords,
        interface: next.interface ?? primarySsh.interface ?? "",
      });
      push("SSH access saved", "success");
      void qc.invalidateQueries({ queryKey: ["security-audit"] });
    } catch (e) {
      push("SSH access was not saved", "error", e instanceof Error ? e.message : String(e));
    } finally {
      void qc.invalidateQueries({ queryKey: ["ow-acc"] });
      setBusy(null);
    }
  }

  async function onStartTotp() {
    setBusy("totp-gen");
    try {
      const setup = await setupTotp({ algorithm: "SHA1" });
      setTotpSetup(setup);
      push("Scan the QR code, then enter a code to finish", "info");
    } catch (e) {
      push("Setup did not start", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onVerifyTotp(ev: FormEvent) {
    ev.preventDefault();
    const code = totpCode.trim();
    if (!code || busy != null) return;
    setBusy("totp-verify");
    try {
      await verifyTotp(code);
      setTotpCode("");
      setTotpSetup(null);
      push("Two-step verification is on", "success");
      void qc.invalidateQueries({ queryKey: ["totp-status"] });
      void qc.invalidateQueries({ queryKey: ["security-audit"] });
    } catch (e) {
      push("The code was not accepted", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <StudioCard
          title="Administrator password"
          subtitle="Signs in to this console, and to SSH as root"
          badge={
            pwSaved ? (
              <StatusPill tone="good" dot>Updated</StatusPill>
            ) : (
              <StatusPill tone="accent" dot>Recommended</StatusPill>
            )
          }
        >
          <form onSubmit={onChangePassword} className="space-y-3 text-xs">
            <label className="block space-y-1">
              <span className="text-muted">Current password</span>
              <input
                type="password"
                autoComplete="current-password"
                value={currentPw}
                onChange={(e) => setCurrentPw(e.target.value)}
                placeholder="Enter current password"
                className="og-input"
              />
            </label>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <label className="block space-y-1">
                <span className="text-muted">New password</span>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={newPw}
                  onChange={(e) => setNewPw(e.target.value)}
                  placeholder="Minimum 8 characters"
                  className="og-input"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-muted">New password again</span>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={confirmPw}
                  onChange={(e) => setConfirmPw(e.target.value)}
                  placeholder="Repeat new password"
                  className="og-input"
                />
              </label>
            </div>

            <ul className="space-y-1 rounded-xl border border-rule bg-raised/60 p-2.5" aria-label="Password requirements">
              {pwRules.map((rule) => (
                <li key={rule.label} className="flex items-center gap-2 text-xs">
                  {rule.ok ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-good-ink" aria-hidden />
                  ) : (
                    <Circle className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
                  )}
                  <span className={rule.ok ? "text-ink" : "text-muted"}>{rule.label}</span>
                </li>
              ))}
            </ul>

            {newPw.length > 0 && pwIssues.length > 0 && (
              <p role="status" className="text-warn-ink">
                {pwIssues[0]}
              </p>
            )}

            {pwWarning && <p role="alert" className="text-bad-ink">{pwWarning}</p>}
            <p className="text-muted">Changing it signs out other sessions and revokes every API token.</p>

            <div className="flex items-center justify-end">
              <button
                type="submit"
                disabled={busy != null || !currentPw || pwIssues.length > 0}
                className="og-btn og-btn-primary og-btn-sm"
              >
                <Lock className="h-3.5 w-3.5" aria-hidden />
                {busy === "pw" ? "Updating…" : "Change password"}
              </button>
            </div>
          </form>
        </StudioCard>

        <StudioCard
          title="SSH access"
          subtitle="Add your public key, then turn password sign-in off"
          badge={
            <StatusPill tone={keyOnly ? "good" : "neutral"} dot>
              {keyOnly ? "Keys only" : `${sshKeys.length} key${sshKeys.length === 1 ? "" : "s"}`}
            </StatusPill>
          }
        >
          <QueryErrorBanner title="SSH access state unavailable" error={accQ.error} onRetry={() => void accQ.refetch()} className="mb-3" />

          <form onSubmit={onAddSshKey} className="space-y-2.5 text-xs">
            <label className="block space-y-1">
              <span className="text-muted">SSH public key</span>
              <textarea
                rows={2}
                value={sshKey}
                onChange={(e) => setSshKey(e.target.value)}
                placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... operator@workstation"
                className="og-input font-mono text-[11px]"
              />
            </label>
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-muted">
                <Terminal className="h-3.5 w-3.5" aria-hidden />
                {primarySsh ? `Dropbear :${primarySsh.port} (${primarySsh.interface || "all interfaces"})` : "Dropbear SSH"}
              </span>
              <button
                type="submit"
                disabled={busy != null || !sshKey.trim()}
                className="og-btn og-btn-sm shrink-0"
              >
                <KeyRound className="h-3.5 w-3.5" aria-hidden />
                {busy === "ssh-add" ? "Adding…" : "Add key"}
              </button>
            </div>
          </form>

          {sshKeys.length > 0 && (
            <div className="mt-3 space-y-1 rounded-xl border border-rule bg-fill/40 p-2.5 text-xs">
              <div className="text-[11px] font-semibold uppercase tracking-[0.04em] text-muted">Authorized keys</div>
              {sshKeys.slice(0, 3).map((k) => (
                <div key={k.fingerprint || String(k.line)} className="flex items-center justify-between gap-2 font-mono text-[11px]">
                  <span className="truncate text-ink">{k.comment || k.fingerprint}</span>
                  <span className="shrink-0 text-muted">{k.keyType}</span>
                </div>
              ))}
              {sshKeys.length > 3 && <div className="text-[11px] text-muted">+{sshKeys.length - 3} more keys</div>}
            </div>
          )}

          <div className="mt-3 rounded-xl border border-rule bg-raised/60 px-3 py-2.5">
            <Switch
              checked={keyOnly}
              disabled={busy != null || !primarySsh || (!keyOnly && shellKeys === 0)}
              onChange={(next) => void onSaveSsh({ keyOnly: next })}
              label="SSH keys only"
              description={shellKeys === 0 ? "Add a key above first, so you are not locked out" : "Turns off SSH password sign-in"}
            />
            <label className="mt-3 block space-y-1 text-xs">
              <span className="text-muted">SSH listens on</span>
              <select
                value={primarySsh?.interface ?? ""}
                disabled={busy != null || !primarySsh}
                onChange={(e) => void onSaveSsh({ interface: e.target.value })}
                className="og-input"
              >
                <option value="">All interfaces (recommended)</option>
                {interfaces.map((n) => <option key={n} value={n}>{n === "lan" ? "lan (local network)" : n}</option>)}
              </select>
              <span className="block text-[11px] text-muted">The firewall blocks SSH on the cellular side either way. A change asks for confirmation.</span>
            </label>
          </div>
        </StudioCard>
      </div>

      <StudioCard
        title="Two-step verification (optional)"
        subtitle="Sensitive actions then ask for a code from an authenticator app"
        badge={
          <StatusPill tone={totpQ.data?.enabled ? "good" : "neutral"} dot>
            {totpQ.data?.enabled ? "On" : "Optional"}
          </StatusPill>
        }
      >
        <QueryErrorBanner title="TOTP status unavailable" error={totpQ.error} onRetry={() => void totpQ.refetch()} className="mb-3" />

        {totpQ.data?.enabled ? (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-good/35 bg-good-soft/50 px-3.5 py-2.5 text-xs">
            <span className="inline-flex items-center gap-2 font-semibold text-good-ink">
              <ShieldCheck className="h-4 w-4" aria-hidden />
              On, with {totpQ.data.recoveryCodesRemaining} recovery codes left.
            </span>
            <span className="text-muted">Change it at any time in Vault &amp; OS.</span>
          </div>
        ) : !totpSetup ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rule bg-raised/60 p-3 text-xs">
            <div className="flex items-start gap-2.5">
              <Smartphone className="mt-0.5 h-4 w-4 shrink-0 text-accent" aria-hidden />
              <div>
                <div className="font-semibold text-ink">Set up an authenticator app</div>
                <p className="mt-0.5 text-muted">
                  The QR code is drawn in this browser. Nothing is sent to another service.
                </p>
              </div>
            </div>
            <button
              type="button"
              disabled={busy != null}
              onClick={() => void onStartTotp()}
              className="og-btn og-btn-sm shrink-0"
            >
              {busy === "totp-gen" ? "Generating…" : "Set up"}
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-[auto_minmax(0,1fr)]">
            <div className="flex flex-col items-center justify-center rounded-xl border border-rule bg-raised/60 p-3">
              {qrData ? (
                <div className="rounded-lg bg-white p-2 shadow-sm">
                  <svg
                    viewBox={qrData.viewBox}
                    role="img"
                    aria-label="TOTP authenticator QR code"
                    shapeRendering="crispEdges"
                    className="block h-44 w-44"
                  >
                    <rect width="100%" height="100%" fill="#ffffff" />
                    <path d={qrData.path} fill="#000000" />
                  </svg>
                </div>
              ) : (
                <div className="p-4 text-xs text-muted">Use manual secret key on the right</div>
              )}
              <span className="mt-2 text-[11px] text-muted">Scan with 1Password, Authy, or Google Authenticator</span>
            </div>

            <div className="space-y-3 text-xs">
              <div className="rounded-xl border border-rule bg-raised/60 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-ink">Or type this secret</span>
                  <CopyButton value={totpSetup.secret} label="Copy secret" />
                </div>
                <div className="mt-1.5 break-all rounded-lg bg-fill px-2.5 py-1.5 font-mono text-[11px] text-ink">
                  {totpSetup.secret}
                </div>
              </div>

              <div className="rounded-xl border border-rule bg-raised/60 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-ink">{totpSetup.recoveryCodes.length} recovery codes, shown once</span>
                  <CopyButton value={totpSetup.recoveryCodes.join("\n")} label="Copy codes" />
                </div>
                <div className="mt-2 grid grid-cols-2 gap-1.5 font-mono text-[11px] sm:grid-cols-4">
                  {totpSetup.recoveryCodes.map((code) => (
                    <span key={code} className="rounded bg-fill px-2 py-1 text-center text-ink tabular">
                      {code}
                    </span>
                  ))}
                </div>
              </div>

              <form onSubmit={onVerifyTotp} className="flex flex-wrap items-center gap-2">
                <input
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="Enter 6-digit authenticator code"
                  aria-label="6-digit TOTP verification code"
                  className="og-input flex-1 font-mono tabular"
                />
                <button
                  type="submit"
                  disabled={busy != null || !totpCode.trim()}
                  className="og-btn og-btn-primary og-btn-sm shrink-0"
                >
                  {busy === "totp-verify" ? "Verifying…" : "Turn on"}
                </button>
              </form>
            </div>
          </div>
        )}
      </StudioCard>
    </div>
  );
}
