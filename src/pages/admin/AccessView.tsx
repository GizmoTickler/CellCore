import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useDraft } from "../../lib/draft";
import { Badge, Button, Callout, CardHeader, Cols, CopyButton, DataTable, EmptyState, Field, Input, SaveBar, Select, Skeleton, StateWord, Switch, type Column } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { LoadError, Mono, TextArea, adminSend, errText, useAdmin, useGuarded } from "./shared";

interface DropbearCfg {
  id: string;
  enabled: boolean;
  port: number;
  passwordAuth: boolean;
  rootPasswordAuth: boolean;
  interface: string;
}
interface AuthKey {
  line: number;
  keyType: string;
  bits: number;
  fingerprint: string;
  comment: string;
  options: string | null;
  forcedCommand: string | null;
}
interface AccessResp {
  instances: DropbearCfg[];
  service: { running: boolean; pid: number | null };
  listening: number[];
  interfaces: string[];
  keys: AuthKey[];
  keyErrors: { line: number; error: string }[];
  shellKeys: number;
}

function DropbearCard({ cfg, data, onSaved }: { cfg: DropbearCfg; data: AccessResp; onSaved: () => unknown }) {
  // Drafts: a refetch never overwrites settings being edited.
  const [port, setPort, portD] = useDraft(String(cfg.port), "");
  const [pw, setPw, pwD] = useDraft(cfg.passwordAuth, false);
  const [rootPw, setRootPw, rootPwD] = useDraft(cfg.rootPasswordAuth, false);
  const [iface, setIface, ifaceD] = useDraft(cfg.interface, "");
  const guard = useGuarded();
  const dirty = port !== String(cfg.port) || pw !== cfg.passwordAuth || rootPw !== cfg.rootPasswordAuth || iface !== cfg.interface;
  const noShellKey = data.shellKeys === 0;
  const listening = data.listening.includes(cfg.port);
  const portNum = Number(port);
  const portBad = !port || portNum < 1 || portNum > 65535;
  const drafts = [portD, pwD, rootPwD, ifaceD];

  const apply = () =>
    guard.run({
      title: "Apply the SSH settings?",
      body: (
        <>
          <p>The SSH server restarts with the new settings. Sessions that are open stay up; new ones use the new settings.</p>
          {port !== String(cfg.port) && (
            <p>
              New connections must use port <b className="qm-fig">{port}</b>. That includes any automation that connects to this gateway.
            </p>
          )}
          {iface !== cfg.interface && (
            <p>
              SSH will only answer on <b>{iface || "every interface"}</b>.
            </p>
          )}
          <p className="text-xs text-muted">If the server does not come back on the new port, the gateway puts the previous settings back by itself.</p>
        </>
      ),
      confirmLabel: "Apply",
      tone: "primary",
      action: (confirm) => adminSend("POST", "/access/dropbear", { id: cfg.id, port, passwordAuth: pw, rootPasswordAuth: rootPw, interface: iface, confirm }),
      success: "SSH settings applied and checked",
      onDone: async () => {
        await onSaved();
        for (const x of drafts) x.reset();
      },
    });

  return (
    <div className="[&+&]:mt-6 [&+&]:border-t [&+&]:border-rule [&+&]:pt-5">
      <CardHeader
        title="SSH server"
        subtitle="SSH gives a command line on the gateway over the network. The server is Dropbear."
        meta={
          <StateWord tone={!data.service.running ? "bad" : listening ? "good" : "warn"}>
            {!data.service.running ? "Stopped" : listening ? `Listening on port ${cfg.port}` : `Running, not listening on port ${cfg.port}`}
          </StateWord>
        }
      />
      <div className="border-t border-rule">
        <Field label="Port" htmlFor="adm-ssh-port" hint="22 is the usual one." edited={port !== String(cfg.port)} error={portBad ? "Enter a port from 1 to 65535." : undefined}>
          <Input id="adm-ssh-port" className="!w-24 font-mono" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, "").slice(0, 5))} aria-invalid={portBad || undefined} />
        </Field>
        <Field label="Answer on" htmlFor="adm-ssh-if" hint="Limit SSH to one network interface, or leave it open on all." edited={iface !== cfg.interface}>
          <Select id="adm-ssh-if" value={iface} onChange={(e) => setIface(e.target.value)}>
            <option value="">Every interface</option>
            {data.interfaces.map((i) => (
              <option key={i} value={i}>
                {i}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Sign in with a password" hint={noShellKey ? "Stays on until a key that can open a command line is added, so you cannot lock yourself out." : "Off is safer. Keys keep working either way."} edited={pw !== cfg.passwordAuth}>
          <Switch checked={pw} onChange={setPw} disabled={noShellKey && pw} ariaLabel="Sign in with a password" />
        </Field>
        <Field label="Let root sign in with a password" hint="root is the only account on this gateway, so this decides whether a password alone is enough." edited={rootPw !== cfg.rootPasswordAuth}>
          <Switch checked={rootPw} onChange={setRootPw} disabled={noShellKey && rootPw} ariaLabel="Let root sign in with a password" />
        </Field>
      </div>
      <SaveBar
        open={dirty}
        message="SSH settings changed"
        detail="Applying restarts the SSH server."
        saveLabel="Apply"
        disabled={portBad}
        saving={guard.busy}
        onSave={apply}
        onDiscard={() => drafts.forEach((x) => x.reset())}
      />
      {guard.modal}
    </div>
  );
}

export function AccessView() {
  const q = useAdmin<AccessResp>("/access");
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const guard = useGuarded();
  const [newKey, setNewKey] = useState("");
  const [adding, setAdding] = useState(false);
  const refresh = () => qc.invalidateQueries({ queryKey: ["admin", "/access"] });

  if (q.isLoading) return <Skeleton className="mt-6 h-80" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the SSH settings" error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const pwLogin = d.instances.some((i) => i.passwordAuth && i.rootPasswordAuth);

  async function addKey() {
    setAdding(true);
    try {
      await adminSend("POST", "/access/keys", { key: newKey.trim() });
      toast("Key added", "success");
      setNewKey("");
      await refresh();
    } catch (e) {
      toast("Couldn't add the key", "error", errText(e));
    } finally {
      setAdding(false);
    }
  }

  const remove = (k: AuthKey) =>
    guard.run({
      title: "Remove this key?",
      body: (
        <>
          <p>
            <b>{k.comment || "This key"}</b> (<Mono>{k.fingerprint}</Mono>) can no longer sign in. Sessions that are already open stay up.
          </p>
          {k.forcedCommand && <p>This key runs one fixed command, so something automated probably depends on it.</p>}
        </>
      ),
      confirmLabel: "Remove the key",
      action: (confirm) => adminSend("DELETE", "/access/keys", { fingerprint: k.fingerprint, confirm }),
      success: "Key removed",
      onDone: () => void refresh(),
    });

  const columns: Array<Column<AuthKey>> = [
    {
      id: "name",
      header: "Key",
      wrap: true,
      cell: (k) => (
        <span className="block min-w-0 py-1">
          <span className="block break-all font-[550] text-ink">{k.comment || "No name"}</span>
          <span className="mt-0.5 flex min-w-0 items-center gap-1 text-xs text-muted">
            <span className="qm-fig shrink-0">
              {k.keyType.replace(/^ssh-|ecdsa-sha2-/, "")} {k.bits}
            </span>
            <span className="qm-fig min-w-0 max-w-[24ch] truncate" title={k.fingerprint}>
              {k.fingerprint}
            </span>
            <CopyButton value={k.fingerprint} label="" />
          </span>
        </span>
      ),
    },
    {
      id: "use",
      header: "Can",
      priority: 2,
      foldText: (k) => (k.forcedCommand ? "run one command" : "open a command line"),
      cell: (k) => (k.forcedCommand ? <Badge variant="warning">Run one command</Badge> : <Badge variant="success">Open a command line</Badge>),
    },
  ];


  return (
    <>
      {!pwLogin && d.shellKeys <= 1 && (
        <Callout className="mt-4" tone="warn" title={d.shellKeys === 0 ? "No key can open a command line and password sign-in is off" : "Only one key can open a command line"}>
          Add a second key, so that losing one does not lock you out of SSH.
        </Callout>
      )}
      <Cols first>
        <div>
          {d.instances.map((cfg) => (
            <DropbearCard key={cfg.id} cfg={cfg} data={d} onSaved={refresh} />
          ))}
        </div>
        <div>
          <CardHeader title="Keys that may sign in" subtitle="A key is safer than a password. Each line is one public key; the matching private key stays on your computer." meta={`${d.keys.length}`} />
          <DataTable
            caption="Authorized SSH keys"
            columns={columns}
            rows={d.keys}
            rowKey={(k) => k.fingerprint + k.line}
            empty={<EmptyState title="No keys yet" hint="Paste a public key below to sign in without a password." />}
            rowActions={(k) => (
              <Button variant="ghost" destructive size="sm" aria-label={`Remove the key ${k.comment || k.fingerprint}`} onClick={() => remove(k)}>
                Remove
              </Button>
            )}
          />
          {d.keys.some((k) => k.forcedCommand) && (
            <p className="mt-2 text-xs text-muted">
              {d.keys
                .filter((k) => k.forcedCommand)
                .map((k) => (
                  <span key={k.fingerprint} className="block">
                    {k.comment || "A key"} runs <Mono>{k.forcedCommand}</Mono>
                  </span>
                ))}
            </p>
          )}
          {d.keyErrors.length > 0 && (
            <Callout tone="warn" className="mt-3" title="Some lines of the key file could not be read">
              {d.keyErrors.map((e) => `Line ${e.line}: ${e.error}`).join(". ")}
            </Callout>
          )}
          <form
            className="mt-5"
            onSubmit={(e) => {
              e.preventDefault();
              if (newKey.trim() && !adding) void addKey();
            }}
          >
            <label htmlFor="adm-newkey" className="block text-xs font-[550] text-ink">
              Add a public key
            </label>
            <TextArea id="adm-newkey" rows={3} className="mt-1.5 font-mono text-xs" value={newKey} onChange={(e) => setNewKey(e.target.value)} spellCheck={false} autoCapitalize="off" placeholder="ssh-ed25519 AAAA… you@laptop" aria-describedby="adm-newkey-h" />
            <p id="adm-newkey-h" className="qm-field-hint !max-w-none">
              One line, usually the contents of a file ending in .pub.
            </p>
            <Button type="submit" className="mt-2" variant="primary" disabled={!newKey.trim()} loading={adding}>
              Add the key
            </Button>
          </form>
        </div>
      </Cols>
      {guard.modal}
    </>
  );
}
