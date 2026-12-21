import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { createApiToken, deleteApiToken, getApiTokens } from "@/lib/api";
import { formatDateTime, formatWhen } from "@/lib/format";
import { CopyButton, EmptyState, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import type { ApiTokenInfo } from "@/types/system";
import { ConfirmButton, Info, SelectField, TextField, inRange, useAction } from "./form";

const NAME = /^[A-Za-z0-9 ._-]{1,40}$/;

export function TokensPanel({ open }: { open: boolean }) {
  const q = useQuery({ queryKey: ["api-tokens"], queryFn: () => getApiTokens<{ tokens: ApiTokenInfo[] }>(), enabled: open });
  const { act, busy } = useAction();
  const [name, setName] = useState("");
  const [kind, setKind] = useState("read");
  const [days, setDays] = useState("");
  const [created, setCreated] = useState<string | null>(null);

  const daysOk = !days.trim() || inRange(days, 1, 3650);
  const tokens = q.data?.tokens ?? [];

  return (
    <div className="space-y-4 text-xs">
      <QueryErrorBanner title="API tokens unavailable" error={q.error} onRetry={() => void q.refetch()} />
      <form
        className="space-y-3 rounded-xl border border-rule p-3"
        onSubmit={(e) => {
          e.preventDefault();
          void act(
            "new",
            async () => {
              const res = await createApiToken({ name: name.trim(), kind, ...(days.trim() ? { expiresInDays: Number(days) } : {}) });
              setCreated(typeof res.token === "string" ? res.token : null);
              setName("");
              setDays("");
            },
            { ok: "Token created", fail: "Token was not created", keys: [["api-tokens"]] }
          );
        }}
      >
        <div className="font-semibold text-ink">New token</div>
        <TextField label="Name" value={name} onChange={setName} mono={false} maxLength={40} error={name && !NAME.test(name.trim()) ? "Use letters, digits, spaces, '-', '_' and '.' only." : null} />
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <SelectField label="Access" value={kind} onChange={setKind} options={[["read", "Read only"], ["rw", "Read and write"]]} />
          <TextField
            label="Expires after (days)"
            inputMode="numeric"
            value={days}
            onChange={setDays}
            error={daysOk ? null : "Enter 1 to 3650 days."}
            hint={kind === "rw" ? "Left blank, a read and write token expires after 90 days." : "Left blank, a read only token never expires."}
          />
        </div>
        <div className="flex justify-end">
          <button type="submit" disabled={busy != null || !NAME.test(name.trim()) || !daysOk} className="og-btn og-btn-primary og-btn-sm">
            {busy === "new" ? "Creating…" : "Create token"}
          </button>
        </div>
      </form>

      {created && (
        <div role="status" className="rounded-xl border border-good/40 bg-good-soft p-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-ink">Copy the token now. It is shown once.</span>
            <CopyButton value={created} label="Token" />
          </div>
          <div className="mt-1 break-all font-mono text-[11px] text-ink">{created}</div>
        </div>
      )}

      <div className="space-y-2">
        {q.data && tokens.length === 0 && <EmptyState title="No API tokens" hint="Create one for a script, a dashboard or another device." />}
        {tokens.map((t) => (
          <div key={t.id} className="space-y-2 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <span className="break-all font-semibold text-ink">{t.name}</span>
                <StatusPill tone="neutral">{t.kind === "rw" ? "Read and write" : "Read only"}</StatusPill>
                {t.expired && <StatusPill tone="bad">Expired</StatusPill>}
              </div>
              <ConfirmButton
                ariaLabel={`Revoke token ${t.name}`}
                confirmLabel="Revoke token"
                disabled={busy != null}
                onConfirm={() => void act(`del-${t.id}`, () => deleteApiToken(t.id), { ok: "Token revoked", keys: [["api-tokens"]] })}
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden />
              </ConfirmButton>
            </div>
            <Info
              rows={[
                ["Created", formatDateTime(t.createdAt)],
                [t.expired ? "Expired" : "Expires", t.expiresAt == null ? "Never" : formatDateTime(t.expiresAt)],
                ["Last used", t.lastUsedAt == null ? "Never" : formatWhen(t.lastUsedAt)],
                ["Last used from", t.lastUsedIp],
              ]}
            />
          </div>
        ))}
      </div>
    </div>
  );
}
