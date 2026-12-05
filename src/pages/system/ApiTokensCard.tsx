import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { Badge, Button, Callout, Card, CardHeader, CopyButton, DataTable, EmptyState, Input, Modal, Select, Skeleton, type Column } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { ConfirmDialog, DialogFooter, LoadError, Mono, StackField, errText, formatAgo } from "../admin/shared";

type Kind = "read" | "rw";

interface TokenInfo {
  id: string;
  name: string;
  kind: Kind;
  createdAt: number;
  expiresAt: number | null;
  expired: boolean;
  lastUsedAt: number | null;
  lastUsedIp: string | null;
}

const KINDS: Array<{ id: Kind; label: string; hint: string }> = [
  {
    id: "read",
    label: "Read only",
    hint: "Can read status, signal, traffic, failover and VPN state, and the /metrics endpoint. Cannot change anything, and cannot read logs, messages, profiles, backups, the audit log or the SIM and device numbers.",
  },
  {
    id: "rw",
    label: "Read and write",
    hint: "Everything a signed-in browser can do: radio settings, admin tools, firmware updates, backups and restart. Only managing tokens and changing the password stay browser-only.",
  },
];

const EXPIRY: Array<{ id: string; label: string }> = [
  { id: "30", label: "30 days" },
  { id: "90", label: "90 days" },
  { id: "365", label: "1 year" },
  { id: "never", label: "Never" },
];

const now = () => Math.floor(Date.now() / 1000);

function fmtDate(secs: number | null): string {
  if (!secs) return "—";
  return new Date(secs * 1000).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" });
}

export function ApiTokensCard() {
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const q = useQuery({
    queryKey: ["security", "tokens"],
    queryFn: () => apiFetch<{ tokens: TokenInfo[] }>("/api/v1/security/tokens"),
  });

  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<Kind>("read");
  const [expiry, setExpiry] = useState("90");
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<{ name: string; token: string } | null>(null);
  const [revoke, setRevoke] = useState<TokenInfo | null>(null);

  const nameOk = /^[A-Za-z0-9 _.-]{1,40}$/.test(name.trim());

  async function create() {
    setBusy(true);
    try {
      const effectiveExpiry = kind === "rw" && expiry === "never" ? "90" : expiry;
      const res = await apiFetch<{ token: string; info: TokenInfo }>("/api/v1/security/tokens", {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          kind,
          expiresInDays: effectiveExpiry === "never" ? null : Number(effectiveExpiry),
        }),
      });
      setCreateOpen(false);
      setCreated({ name: res.info.name, token: res.token });
      setName("");
      setKind("read");
      void qc.invalidateQueries({ queryKey: ["security", "tokens"] });
    } catch (e) {
      toast("Couldn't create the token", "error", errText(e));
    } finally {
      setBusy(false);
    }
  }

  async function doRevoke() {
    if (!revoke) return;
    setBusy(true);
    try {
      await apiFetch(`/api/v1/security/tokens/${encodeURIComponent(revoke.id)}`, { method: "DELETE" });
      toast("Token revoked", "success", `${revoke.name} no longer works.`);
      setRevoke(null);
      void qc.invalidateQueries({ queryKey: ["security", "tokens"] });
    } catch (e) {
      toast("Couldn't revoke the token", "error", errText(e));
    } finally {
      setBusy(false);
    }
  }

  const tokens = q.data?.tokens ?? [];
  const full = tokens.length >= 16;

  const columns: Array<Column<TokenInfo>> = [
    {
      id: "name",
      header: "Name",
      cell: (t) => <span className="font-[550] text-ink">{t.name}</span>,
    },
    { id: "kind", header: "Access", priority: 2, foldText: (t) => (t.kind === "rw" ? "read and write" : "read only"), cell: (t) => (t.kind === "rw" ? <Badge variant="warning">Read and write</Badge> : <Badge>Read only</Badge>) },
    {
      id: "expires",
      header: "Expires",
      num: true,
      cell: (t) => (t.expired ? <Badge variant="danger">Expired</Badge> : t.expiresAt ? fmtDate(t.expiresAt) : "Never"),
    },
    {
      id: "used",
      header: "Last used",
      priority: 2,
      cell: (t) => (
        <>
          {t.lastUsedAt ? formatAgo(now() - t.lastUsedAt) : "Never"}
          {t.lastUsedIp && <span className="qm-fig ml-2 text-xs text-muted">{t.lastUsedIp}</span>}
        </>
      ),
      foldText: (t) => (t.lastUsedAt ? `${formatAgo(now() - t.lastUsedAt)}${t.lastUsedIp ? ` from ${t.lastUsedIp}` : ""}` : "Never"),
    },
    { id: "created", header: "Created", num: true, priority: 3, cell: (t) => fmtDate(t.createdAt) },
  ];

  return (
    <Card>
      <CardHeader
        title="API tokens"
        subtitle={
          <>
            Long-lived keys for scripts and monitoring. A program sends one as <Mono className="text-ink-2">Authorization: Bearer qmt_…</Mono>
          </>
        }
        meta={q.data ? `${tokens.length} of 16` : undefined}
        action={
          <Button size="sm" onClick={() => setCreateOpen(true)} disabled={full} title={full ? "The gateway keeps at most 16 tokens. Revoke one first." : undefined}>
            <Plus className="h-3.5 w-3.5" aria-hidden /> New token
          </Button>
        }
      />
      {q.isLoading ? (
        <Skeleton className="h-24" />
      ) : q.error ? (
        <LoadError title="Couldn't load the tokens" error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <DataTable
          caption="API tokens"
          columns={columns}
          rows={tokens}
          rowKey={(t) => t.id}
          empty={<EmptyState title="No API tokens" hint="Create one to let a script or a monitoring system read this gateway without your password." />}
          rowActions={(t) => (
            <Button size="sm" variant="ghost" destructive aria-label={`Revoke ${t.name}`} onClick={() => setRevoke(t)}>
              Revoke
            </Button>
          )}
        />
      )}

      <Modal open={createOpen} onClose={() => !busy && setCreateOpen(false)} title="New API token">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (nameOk && !busy) void create();
          }}
        >
          <div className="space-y-4">
            <StackField label="Name" htmlFor="qm-tok-name" hint="What uses it. Letters, digits, spaces and - _ . up to 40 characters.">
              <Input id="qm-tok-name" className="w-full" value={name} onChange={(e) => setName(e.target.value)} placeholder="router-monitor" autoComplete="off" autoFocus />
            </StackField>
            <fieldset>
              <legend className="mb-1.5 text-xs font-[550] text-ink">Access</legend>
              <div className="border-t border-rule">
                {KINDS.map((k) => (
                  <label key={k.id} className="flex min-h-[44px] cursor-pointer items-start gap-3 border-b border-rule py-2.5">
                    <input
                      type="radio"
                      name="qm-tok-kind"
                      className="mt-1 h-4 w-4 shrink-0 accent-[var(--color-accent)]"
                      checked={kind === k.id}
                      onChange={() => {
                        setKind(k.id);
                        if (k.id === "rw" && expiry === "never") setExpiry("90");
                      }}
                    />
                    <span className="min-w-0">
                      <span className="block font-[550] text-ink">{k.label}</span>
                      <span className="mt-0.5 block text-xs text-muted">{k.hint}</span>
                    </span>
                  </label>
                ))}
              </div>
            </fieldset>
            {kind === "rw" && (
              <Callout tone="warn" title="Treat this token like the password">
                Whoever holds it can reconfigure the modem, install software, open the firewall, restore a backup and restart the gateway. Give it the shortest
                expiry that works and revoke it if it may have leaked. Every change it makes is recorded in the audit log under its name.
              </Callout>
            )}
            <StackField label="Expires after" htmlFor="qm-tok-exp" hint={kind === "rw" ? "A read and write token always expires." : undefined}>
              <Select id="qm-tok-exp" value={kind === "rw" && expiry === "never" ? "90" : expiry} onChange={(e) => setExpiry(e.target.value)}>
                {(kind === "rw" ? EXPIRY.filter((x) => x.id !== "never") : EXPIRY).map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.label}
                  </option>
                ))}
              </Select>
            </StackField>
          </div>
          <DialogFooter>
            <Button onClick={() => setCreateOpen(false)} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={!nameOk} loading={busy}>
              Create token
            </Button>
          </DialogFooter>
        </form>
      </Modal>

      <Modal open={created !== null} onClose={() => setCreated(null)} title="Copy the token now">
        {created && (
          <div className="space-y-3">
            <p>
              This is the only time the token for <b>{created.name}</b> is shown. The gateway keeps a fingerprint of it, not the token itself. If you lose
              it, revoke it and create another.
            </p>
            <div className="flex items-start gap-2 rounded-[6px] bg-fill p-3">
              <Mono className="min-w-0 flex-1 select-all text-ink">{created.token}</Mono>
              <CopyButton value={created.token} label="Copy" />
            </div>
            <DialogFooter>
              <Button variant="primary" onClick={() => setCreated(null)}>
                I have copied it
              </Button>
            </DialogFooter>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={revoke !== null}
        onClose={() => setRevoke(null)}
        title="Revoke this token?"
        phrase={revoke?.name}
        confirmLabel="Revoke the token"
        busy={busy}
        onConfirm={() => void doRevoke()}
      >
        <p>
          Anything that uses <b>{revoke?.name}</b> loses access at once. This cannot be undone; you would have to create a new token and update whatever used
          this one.
        </p>
      </ConfirmDialog>
    </Card>
  );
}
