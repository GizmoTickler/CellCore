import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import {
  changePassword,
  createApiToken,
  deleteApiToken,
  getApiTokens,
  getLinkwatch,
  getModemSecrets,
  saveLinkwatch,
  setModemImei,
} from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { CopyButton, InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { InlineConfirmBox, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";
import { AcmePanel } from "./AcmePanel";
import { NotificationsPanel } from "./NotificationsPanel";
import { TotpPanel } from "./TotpPanel";

export type VaultSheetMode = "acme" | "totp" | "tokens" | "identity" | "linkwatch" | "notify";
type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

export function VaultInspectorSheets({
  open,
  mode,
  onClose,
}: {
  open: boolean;
  mode: VaultSheetMode;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);

  const [tokName, setTokName] = useState("");
  const [tokKind, setTokKind] = useState<"read" | "rw">("read");
  const [tokDays, setTokDays] = useState("");
  const [createdTok, setCreatedTok] = useState<string | null>(null);

  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [newImei, setNewImei] = useState("");
  const [imeiPw, setImeiPw] = useState("");
  const [imeiApplyNow, setImeiApplyNow] = useState(false);
  const [confirmImei, setConfirmImei] = useState(false);
  const [imeiPhrase, setImeiPhrase] = useState("");

  const [lwEnabled, setLwEnabled] = useState(true);
  const [lwTarget, setLwTarget] = useState("1.1.1.1");
  const [lwInterval, setLwInterval] = useState("30");
  const [lwFailures, setLwFailures] = useState("3");
  const [lwRefresh, setLwRefresh] = useState(true);
  const [lwSimFailover, setLwSimFailover] = useState(false);

  const tokQ = useQuery({ queryKey: ["api-tokens"], queryFn: () => getApiTokens<Rec>(), enabled: open && mode === "tokens" });
  const secQ = useQuery({ queryKey: ["modem-secrets"], queryFn: () => getModemSecrets<Rec>(), enabled: open && mode === "identity" });
  const lwQ = useQuery({ queryKey: ["linkwatch"], queryFn: () => getLinkwatch<Rec>(), enabled: open && mode === "linkwatch" });

  useEffect(() => {
    if (!open) return;
    setConfirmImei(false);
    setImeiPhrase("");
    setCreatedTok(null);
    if (mode === "linkwatch" && lwQ.data) {
      const cfg = rec(lwQ.data.config);
      setLwEnabled(Boolean(lwQ.data.enabled));
      setLwTarget(s(cfg.pingTarget ?? lwQ.data.pingTarget, "1.1.1.1"));
      setLwInterval(s(cfg.pingInterval ?? lwQ.data.pingInterval, "30"));
      setLwFailures(s(cfg.pingFailures ?? lwQ.data.pingFailures, "3"));
      setLwRefresh((cfg.connectionRefresh ?? lwQ.data.connectionRefresh) !== false);
      setLwSimFailover(Boolean(cfg.autoSimFailover ?? lwQ.data.autoSimFailover));
    }
  }, [open, mode, lwQ.data]);

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string, keys: string[][]) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      for (const k of keys) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      push("Operation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const titles: Record<VaultSheetMode, string> = {
    acme: "Multi-Provider ACME TLS",
    totp: "RFC 6238 TOTP Step-Up MFA",
    tokens: "Scoped API Tokens",
    identity: "Password & Modem Identity",
    linkwatch: "LinkWatch Self-Healing Ladder",
    notify: "Notifications Studio & SMS Inbox",
  };

  return (
    <InspectorSheet open={open} onClose={onClose} title={titles[mode]} widthClass="md:w-[560px] lg:w-[620px]">
      {mode === "acme" && <AcmePanel open={open} />}
      {mode === "totp" && <TotpPanel open={open} />}
      {mode === "notify" && <NotificationsPanel open={open} />}

      {mode === "tokens" && (
        <div className="space-y-3">
          <QueryErrorBanner title="API tokens unavailable" error={tokQ.error} onRetry={() => void tokQ.refetch()} />
          <div className="grid grid-cols-4 gap-1.5">
            <input value={tokName} onChange={(e) => setTokName(e.target.value)} placeholder="Token name" className="og-input" />
            <select value={tokKind} onChange={(e) => setTokKind(e.target.value as "read" | "rw")} className="og-input font-mono">
              <option value="read">read</option>
              <option value="rw">rw</option>
            </select>
            <input value={tokDays} onChange={(e) => setTokDays(e.target.value)} placeholder="Days (opt)" className="og-input font-mono tabular" />
            <button
              type="button"
              disabled={busy != null || !tokName.trim()}
              onClick={async () => {
                setBusy("tok-new");
                try {
                  const days = Number(tokDays);
                  const res = await createApiToken({
                    name: tokName.trim(),
                    kind: tokKind,
                    ...(Number.isFinite(days) && days > 0 ? { expiresInDays: Math.round(days) } : {}),
                  });
                  setCreatedTok(typeof res.token === "string" ? res.token : null);
                  setTokName("");
                  push("API token created", "success");
                  void qc.invalidateQueries({ queryKey: ["api-tokens"] });
                } catch (e) {
                  push("Token creation failed", "error", e instanceof Error ? e.message : String(e));
                } finally {
                  setBusy(null);
                }
              }}
              className="og-btn og-btn-primary og-btn-sm"
            >
              Create
            </button>
          </div>
          {createdTok && (
            <div className="rounded-xl border border-good/40 bg-good-soft p-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-ink">Copy token now (shown once):</span>
                <CopyButton value={createdTok} label="Copy Token" />
              </div>
              <div className="mt-1 break-all font-mono text-[11px] text-ink">{createdTok}</div>
            </div>
          )}
          <div className="space-y-1.5">
            {arr(tokQ.data?.tokens).map((t) => (
              <div key={s(t.id)} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-2 text-xs">
                <div>
                  <span className="font-semibold text-ink">{s(t.name)}</span>{" "}
                  <StatusPill tone="neutral" mono>{s(t.kind)}</StatusPill>
                </div>
                <button
                  type="button"
                  disabled={busy != null}
                  onClick={() => void act(`tok-del-${s(t.id)}`, () => deleteApiToken(s(t.id)), "Token revoked", [["api-tokens"]])}
                  className="og-btn og-btn-ghost og-btn-sm text-bad-ink"
                  aria-label={`Revoke token ${s(t.name)}`}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {mode === "identity" && (
        <div className="space-y-4">
          <QueryErrorBanner title="Modem identity unavailable" error={secQ.error} onRetry={() => void secQ.refetch()} />
          <div className="space-y-1.5 rounded-xl border border-rule bg-fill/50 p-3 text-xs">
            <div className="font-semibold text-ink">Modem Hardware Identifiers</div>
            {(
              [
                ["IMEI", s(secQ.data?.imei, NO_DATA)],
                ["ICCID", s(secQ.data?.iccid, NO_DATA)],
                ["IMSI", s(secQ.data?.imsi, NO_DATA)],
              ] as const
            ).map(([label, val]) => (
              <div key={label} className="flex items-center justify-between gap-2">
                <span className="text-muted">{label}</span>
                <div className="flex items-center gap-1.5">
                  <span className="font-mono text-ink">{val}</span>
                  {val !== NO_DATA && <CopyButton value={val} label={label} />}
                </div>
              </div>
            ))}
          </div>

          <div className="space-y-2">
            <div className="text-xs font-semibold text-ink">Change Admin Password</div>
            <input type="password" value={curPw} onChange={(e) => setCurPw(e.target.value)} placeholder="Current password" className="og-input" />
            <input type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} placeholder="New password" className="og-input" />
            <div className="flex justify-end">
              <button
                type="button"
                disabled={busy != null || !curPw || !newPw}
                onClick={() =>
                  void act("pw", () => changePassword({ currentPassword: curPw, newPassword: newPw }), "Password updated", []).then(() => {
                    setCurPw("");
                    setNewPw("");
                  })
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                Update Password
              </button>
            </div>
          </div>

          <div className="space-y-2 border-t border-rule pt-3">
            <div className="text-xs font-semibold text-ink">Write Modem IMEI (Requires Admin Password)</div>
            <div className="grid grid-cols-2 gap-1.5">
              <input value={newImei} onChange={(e) => setNewImei(e.target.value)} placeholder="15-digit Luhn IMEI" className="og-input font-mono tabular" />
              <input type="password" value={imeiPw} onChange={(e) => setImeiPw(e.target.value)} placeholder="Admin password" className="og-input" />
            </div>
            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 text-xs text-ink-2">
                <input type="checkbox" checked={imeiApplyNow} onChange={(e) => setImeiApplyNow(e.target.checked)} />
                Restart radio immediately (AT+CFUN=1,1)
              </label>
              <button type="button" disabled={!newImei.trim() || !imeiPw} onClick={() => setConfirmImei(true)} className="og-btn og-btn-danger og-btn-sm">
                Set IMEI
              </button>
            </div>
            {confirmImei && (
              <InlineConfirmBox
                phrase="WRITE-IMEI"
                value={imeiPhrase}
                onChange={setImeiPhrase}
                label={`Write IMEI ${newImei.trim()} to modem NV?`}
                busy={busy === "imei"}
                onCancel={() => setConfirmImei(false)}
                onConfirm={() =>
                  void act(
                    "imei",
                    () => setModemImei({ imei: newImei.trim(), password: imeiPw, applyNow: imeiApplyNow }),
                    "IMEI updated",
                    [["modem-secrets"]]
                  ).then(() => {
                    setConfirmImei(false);
                    setImeiPw("");
                  })
                }
              />
            )}
          </div>
        </div>
      )}

      {mode === "linkwatch" && (
        <div className="space-y-3">
          <QueryErrorBanner title="LinkWatch unavailable" error={lwQ.error} onRetry={() => void lwQ.refetch()} />
          {lwQ.data?.runtime != null && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/50 px-3 py-2 text-xs">
              <span className="text-muted">Runtime State</span>
              <StatusPill tone={lwEnabled ? "good" : "neutral"} mono>
                {s(rec(lwQ.data.runtime).status ?? rec(lwQ.data.runtime).state, lwEnabled ? "Armed" : "Idle")}
              </StatusPill>
            </div>
          )}
          <label className="flex items-center gap-2 text-xs text-ink">
            <input type="checkbox" checked={lwEnabled} onChange={(e) => setLwEnabled(e.target.checked)} />
            Enable LinkWatch Self-Healing Ladder
          </label>
          <label className="block space-y-1 text-xs">
            <span className="text-muted">Probe Target IP / Host</span>
            <input value={lwTarget} onChange={(e) => setLwTarget(e.target.value)} className="og-input font-mono" />
          </label>
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1 text-xs">
              <span className="text-muted">Interval (s)</span>
              <input value={lwInterval} onChange={(e) => setLwInterval(e.target.value)} className="og-input font-mono tabular" />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">Failures Before Escalation</span>
              <input value={lwFailures} onChange={(e) => setLwFailures(e.target.value)} className="og-input font-mono tabular" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs text-ink">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={lwRefresh} onChange={(e) => setLwRefresh(e.target.checked)} />
              PDP Bearer Refresh
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={lwSimFailover} onChange={(e) => setLwSimFailover(e.target.checked)} />
              Auto Dual-SIM Failover
            </label>
          </div>
          <div className="flex justify-end">
            <button
              type="button"
              disabled={busy != null}
              onClick={() =>
                void act(
                  "lw",
                  () =>
                    saveLinkwatch({
                      enabled: lwEnabled,
                      pingTarget: lwTarget.trim(),
                      pingInterval: Number(lwInterval) || 30,
                      pingFailures: Number(lwFailures) || 3,
                      connectionRefresh: lwRefresh,
                      autoSimFailover: lwSimFailover,
                    }),
                  "LinkWatch saved",
                  [["linkwatch"], ["tray-linkwatch"]]
                )
              }
              className="og-btn og-btn-primary og-btn-sm"
            >
              Save LinkWatch
            </button>
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
