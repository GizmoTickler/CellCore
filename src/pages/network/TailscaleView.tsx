import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { isCancelled } from "../../lib/disruptive";
import { Badge, Button, Callout, Card, CardHeader, Cols, CopyButton, DataTable, EmptyState, Field, Input, KV, KVGrid, LoadError, Select, Skeleton, Switch, type Column } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { errText, useGuarded } from "../admin/shared";
import { Actions, ApplyNote } from "./shared";
import { GroupHeading, PackageCard, SecretInput, Verdict } from "./VpnParts";
import { VPN, vpnPost, vpnPostGuarded, type TailscaleStatus, type TsPeer, type TsSettings } from "./vpn-api";

const KEY = ["vpn", "tailscale"];

function lastSeen(iso: string | null): string {
  if (!iso) return "";
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return "";
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 3600) return `Seen ${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 172800) return `Seen ${Math.round(s / 3600)} h ago`;
  return `Seen ${Math.round(s / 86400)} days ago`;
}

const PEER_COLUMNS: Array<Column<TsPeer>> = [
  {
    id: "name",
    header: "Device",
    cell: (p) => (
      <span className="inline-flex min-w-0 items-center gap-2">
        <span className="qm-dot" data-tone={p.online ? "good" : undefined} data-hollow={p.online ? undefined : ""} aria-hidden />
        <span className={p.online ? "truncate font-[550]" : "truncate font-[550] text-ink-2"}>{p.hostName}</span>
        {p.exitNode ? <Badge variant="info">Exit node in use</Badge> : p.exitNodeOption ? <Badge variant="neutral">Exit node</Badge> : null}
      </span>
    ),
  },
  { id: "state", header: "State", priority: 2, cell: (p) => (p.online ? "Online" : lastSeen(p.lastSeen) || "Offline"), foldText: (p) => (p.online ? "online" : lastSeen(p.lastSeen) || "offline") },
  { id: "os", header: "System", priority: 2, cell: (p) => p.os || "—" },
  { id: "ip", header: "Address", num: true, align: "right", cell: (p) => p.ips[0] ?? "—" },
];

export function TailscaleView() {
  const toast = useToastStore((s) => s.push);
  const qc = useQueryClient();
  const guard = useGuarded();
  const q = useQuery({
    queryKey: KEY,
    queryFn: () => apiFetch<TailscaleStatus>(`${VPN}/tailscale`),
    refetchInterval: (qq) => (qq.state.data?.job?.job?.state === "running" || qq.state.data?.status?.backendState === "NeedsLogin" ? 3000 : 15000),
  });
  const [busy, setBusy] = useState<string | null>(null);
  const [authKey, setAuthKey] = useState("");
  const [form, setForm] = useState<TsSettings | null>(null);
  const [routesText, setRoutesText] = useState("");

  const d = q.data;
  useEffect(() => {
    if (d && !form) {
      setForm(d.settings);
      setRoutesText(d.settings.advertiseRoutes.join(", "));
    }
  }, [d, form]);

  const refresh = () => qc.invalidateQueries({ queryKey: KEY });

  async function act(tag: string, fn: () => Promise<unknown>, okMsg: string) {
    setBusy(tag);
    try {
      await fn();
      toast(okMsg, "success");
      await refresh();
    } catch (e) {
      if (!isCancelled(e)) toast("Tailscale: action failed", "error", errText(e));
    } finally {
      setBusy(null);
    }
  }

  if (q.error && !q.data) return <LoadError className="mt-6" title="Couldn't load Tailscale status" error={q.error} onRetry={() => q.refetch()} />;
  if (!d || !form)
    return (
      <div className="space-y-4 py-6" aria-busy="true">
        <Skeleton className="h-7 w-48" />
        <Skeleton className="h-40 w-full" />
      </div>
    );

  const st = d.status;
  const me = st?.selfNode;
  const peers = st?.peers ?? [];
  const online = peers.filter((p) => p.online).length;
  const exitPeers = peers.filter((p) => p.exitNodeOption);
  const unsupported = new Set(d.capabilities.unsupported);

  const v = !d.installed
    ? { title: "Not installed", body: "Install Tailscale below to reach this gateway from your own devices, wherever they are.", tone: "muted" as const }
    : !d.service.running
      ? { title: "Stopped", body: "Tailscale is installed but not running. Remote access over the tailnet is off.", tone: "muted" as const }
      : st?.backendState === "Running"
        ? { title: "Connected", body: `Reachable from your tailnet${st.tailnet ? ` (${st.tailnet})` : ""}.`, tone: "good" as const }
        : st?.backendState === "NeedsLogin" || st?.backendState === "NeedsMachineAuth"
          ? { title: "Needs sign-in", body: "Running, but this modem has not joined a tailnet yet. Sign in below.", tone: "warn" as const }
          : { title: st?.backendState || "Starting", body: "Tailscale is starting.", tone: "warn" as const };

  const changed = (k: keyof TsSettings) => JSON.stringify(form[k]) !== JSON.stringify(d.settings[k]);

  function save() {
    if (!form) return;
    const routes = routesText
      .split(/[\s,]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    const body: Record<string, unknown> = {};
    if (changed("hostname")) body.hostname = form.hostname;
    if (changed("acceptRoutes")) body.acceptRoutes = form.acceptRoutes;
    if (JSON.stringify(routes) !== JSON.stringify(d!.settings.advertiseRoutes)) body.advertiseRoutes = routes;
    if (changed("advertiseExitNode")) body.advertiseExitNode = form.advertiseExitNode;
    if (changed("exitNode")) body.exitNode = form.exitNode;
    if (changed("ssh")) body.ssh = form.ssh;
    if (changed("shieldsUp")) body.shieldsUp = form.shieldsUp;
    if (Object.keys(body).length === 0) {
      toast("Nothing changed", "info");
      return;
    }
    const usingExit = "exitNode" in body && form.exitNode !== "";
    guard.run({
      title: usingExit ? `Use ${form.exitNode} as exit node?` : "Apply Tailscale settings?",
      body: usingExit ? (
        <div className="space-y-2 text-sm text-ink-2">
          <p>This modem's traffic, and LAN traffic it forwards, will leave through {form.exitNode}.</p>
          <ul className="list-disc pl-5 space-y-1">
            <li>Latency and the public IP become those of that device.</li>
            <li>If that device or its connection fails, forwarded LAN / failover traffic stops until the exit node is cleared.</li>
          </ul>
        </div>
      ) : (
        <p className="text-sm text-ink-2">Changes take effect immediately{d!.service.running ? "" : " the next time Tailscale runs"}.</p>
      ),
      tone: usingExit || body.shieldsUp === true ? "danger" : "primary",
      confirmLabel: "Apply",
      action: (confirm) => vpnPostGuarded("Tailscale exit node change", "/tailscale/settings", { ...body, confirm }),
      onDone: () => {
        setForm(null);
        refresh();
      },
      success: "Tailscale settings applied",
    });
  }

  const set = <K extends keyof TsSettings>(k: K, val: TsSettings[K]) => setForm({ ...form, [k]: val });
  const noFlag = (f: string, hint: string) => (unsupported.has(f) ? "Not available in this Tailscale build." : hint);
  const dirty = JSON.stringify(form) !== JSON.stringify(d.settings) || routesText !== d.settings.advertiseRoutes.join(", ");

  return (
    <div>
      <Cols>
        <section>
          <CardHeader title="Tailscale" meta={d.package ? `${d.package.name} ${d.package.version}` : undefined} />
          <Verdict tone={v.tone} title={v.title}>
            {v.body}
          </Verdict>
          {d.warnings.map((w) => (
            <Callout key={w} tone="warn" className="mt-3">
              {w}
            </Callout>
          ))}
          {st?.health && st.health.length > 0 && (
            <Callout tone="info" title="Tailscale reports" className="mt-3">
              <ul className="list-disc pl-4">
                {st.health.map((h) => (
                  <li key={h}>{h}</li>
                ))}
              </ul>
            </Callout>
          )}
          {st?.authUrl && (
            <Callout
              tone="warn"
              title="Approve this gateway to finish signing in"
              className="mt-3"
              action={
                <a href={st.authUrl} target="_blank" rel="noreferrer" className="qm-btn qm-btn-sm">
                  Open link <ExternalLink className="h-3.5 w-3.5" aria-hidden />
                </a>
              }
            >
              <span className="qm-fig break-all">{st.authUrl}</span>
            </Callout>
          )}
          {me && st?.backendState === "Running" && (
            <KVGrid cols={2} className="mt-4">
              <KV label="Tailnet address">
                <span className="inline-flex items-center gap-1.5">
                  {me.ips[0] ?? "—"}
                  {me.ips[0] && <CopyButton value={me.ips[0]} />}
                </span>
              </KV>
              <KV label="Name">{me.dnsName || me.hostName}</KV>
              <KV label="Tailnet" text>
                {st.tailnet ?? "—"}
              </KV>
              <KV label="Version">{st.version}</KV>
            </KVGrid>
          )}
          {d.installed && (
            <>
              <Actions>
                {d.service.running ? (
                  <Button
                    variant="secondary"
                    disabled={busy !== null}
                    onClick={() =>
                      guard.run({
                        title: "Stop Tailscale?",
                        body: <p className="text-sm text-ink-2">Any remote session over the tailnet (including this page, if you are using it that way) is cut.</p>,
                        confirmLabel: "Stop",
                        action: () => vpnPost("/tailscale/service", { action: "stop" }),
                        onDone: () => refresh(),
                        success: "Tailscale stopped",
                      })
                    }
                  >
                    Stop…
                  </Button>
                ) : (
                  <Button variant="primary" loading={busy === "start"} disabled={busy !== null} onClick={() => act("start", () => vpnPost("/tailscale/service", { action: "start" }), "Tailscale started")}>
                    Start
                  </Button>
                )}
                {st?.backendState === "Running" && (
                  <Button
                    variant="ghost" destructive
                    disabled={busy !== null}
                    onClick={() =>
                      guard.run({
                        title: "Log out of the tailnet?",
                        body: <p className="text-sm text-ink-2">Remote access over Tailscale stops until this modem is approved again.</p>,
                        confirmLabel: "Log out",
                        action: (confirm) => vpnPost("/tailscale/logout", { confirm }),
                        onDone: () => refresh(),
                        success: "Logged out",
                      })
                    }
                  >
                    Log out…
                  </Button>
                )}
              </Actions>
              <div className="mt-4 border-t border-rule pt-3">
                <Switch
                  checked={d.service.enabledAtBoot}
                  disabled={busy !== null}
                  onChange={(on) => act("boot", () => vpnPost("/tailscale/service", { action: on ? "enable" : "disable" }), on ? "Starts at boot" : "Won't start at boot")}
                  label="Start at boot"
                  description="Applies as soon as you switch it."
                />
              </div>
            </>
          )}
        </section>

        <section>
          <CardHeader title="Devices" meta={st ? `${online} of ${peers.length} online` : undefined} />
          <DataTable
            caption="Devices on the tailnet"
            columns={PEER_COLUMNS}
            rows={peers}
            rowKey={(p) => `${p.hostName}-${p.ips[0] ?? ""}`}
            empty={
              <EmptyState
                className="!py-0"
                title={d.installed ? "No other devices to show" : "Tailscale is not installed"}
                hint={d.installed ? "Devices on your tailnet appear here while Tailscale is connected." : "Install it below to see your tailnet here."}
              />
            }
          />
        </section>
      </Cols>

      {d.installed && d.service.running && st?.backendState !== "Running" && (
        <Card>
          <CardHeader title="Sign in" subtitle={`Leave the key empty to get an approval link, or paste a pre-authorization key.${!d.capabilities.oauthKeys ? " OAuth client secrets are not supported by this build." : ""}`} />
          <Field label="Auth key" hint="Optional. Starts with tskey-auth." htmlFor="ts-auth-key">
            <SecretInput id="ts-auth-key" placeholder="tskey-auth-…" value={authKey} onChange={(e) => setAuthKey(e.target.value)} />
          </Field>
          <Actions>
            <Button
              variant="primary"
              loading={busy === "login"}
              disabled={busy !== null}
              onClick={() =>
                act(
                  "login",
                  async () => {
                    await vpnPost("/tailscale/login", authKey.trim() ? { authKey: authKey.trim() } : {});
                    setAuthKey("");
                  },
                  authKey.trim() ? "Signed in with the auth key" : "Approval link requested"
                )
              }
            >
              Sign in
            </Button>
          </Actions>
        </Card>
      )}

      {d.installed && (
        <Card>
          <CardHeader title="Settings" />
          <Field label="Device name" hint={noFlag("hostname", "How this gateway appears on the tailnet.")} htmlFor="ts-hostname" edited={changed("hostname")}>
            <Input id="ts-hostname" placeholder={me?.hostName ?? "modem-gateway"} value={form.hostname} onChange={(e) => set("hostname", e.target.value)} disabled={unsupported.has("hostname")} autoCapitalize="off" spellCheck={false} />
          </Field>

          <GroupHeading>Sharing the LAN</GroupHeading>
          <Field
            label="Share these LAN networks"
            hint={noFlag("advertise-routes", "Lets tailnet devices reach devices behind this gateway. Separate several with commas.")}
            htmlFor="ts-routes"
            edited={routesText !== d.settings.advertiseRoutes.join(", ")}
          >
            <Input id="ts-routes" className="font-mono" placeholder={d.lanCidr ?? "192.168.1.0/24"} value={routesText} onChange={(e) => setRoutesText(e.target.value)} disabled={unsupported.has("advertise-routes")} autoCapitalize="off" spellCheck={false} />
            {d.lanCidr && !routesText.includes(d.lanCidr) && (
              <Button className="mt-2" size="sm" variant="secondary" onClick={() => setRoutesText(routesText.trim() ? `${routesText.trim()}, ${d.lanCidr}` : d.lanCidr!)}>
                Add this gateway's LAN ({d.lanCidr})
              </Button>
            )}
          </Field>
          <Field label="Use networks other devices share" hint={noFlag("accept-routes", "Routes to networks that other tailnet devices offer.")} edited={changed("acceptRoutes")}>
            <Switch checked={form.acceptRoutes} onChange={(x) => set("acceptRoutes", x)} disabled={unsupported.has("accept-routes")} ariaLabel="Use networks other devices share" />
          </Field>

          <GroupHeading>Exit nodes</GroupHeading>
          <Field label="Offer this gateway as an exit node" hint={noFlag("advertise-exit-node", "Tailnet devices that choose it browse over this gateway's cellular data.")} edited={changed("advertiseExitNode")}>
            <Switch checked={form.advertiseExitNode} onChange={(x) => set("advertiseExitNode", x)} disabled={unsupported.has("advertise-exit-node") || form.exitNode !== ""} ariaLabel="Offer this gateway as an exit node" />
          </Field>
          <Field
            label="Send this gateway's traffic through"
            hint={d.warpLanActive ? "Unavailable while WARP routes LAN traffic." : noFlag("exit-node", "Another tailnet device carries this gateway's traffic, and the LAN traffic it forwards.")}
            htmlFor="ts-exit"
            edited={changed("exitNode")}
          >
            <Select id="ts-exit" value={form.exitNode} onChange={(e) => set("exitNode", e.target.value)} disabled={unsupported.has("exit-node") || d.warpLanActive || form.advertiseExitNode}>
              <option value="">No exit node (normal cellular path)</option>
              {form.exitNode && !exitPeers.some((p) => p.hostName === form.exitNode || p.dnsName === form.exitNode || p.ips.includes(form.exitNode)) && <option value={form.exitNode}>{form.exitNode}</option>}
              {exitPeers.map((p) => (
                <option key={p.hostName} value={p.ips[0] ?? p.hostName} disabled={!p.online}>
                  {p.hostName}
                  {p.online ? "" : " (offline)"}
                </option>
              ))}
            </Select>
          </Field>

          <GroupHeading>Access</GroupHeading>
          <Field label="Tailscale SSH" hint={noFlag("ssh", "Sign in to this gateway over SSH with your tailnet identity and access rules.")} edited={changed("ssh")}>
            <Switch checked={form.ssh} onChange={(x) => set("ssh", x)} disabled={unsupported.has("ssh")} ariaLabel="Tailscale SSH" />
          </Field>
          <Field label="Block incoming connections" hint={noFlag("shields-up", "Shields up: refuses every connection from the tailnet to this gateway, including this console.")} edited={changed("shieldsUp")}>
            <Switch checked={form.shieldsUp} onChange={(x) => set("shieldsUp", x)} disabled={unsupported.has("shields-up")} ariaLabel="Block incoming connections" />
          </Field>
          <Actions>
            <Button variant="primary" disabled={busy !== null || !dirty} onClick={save}>
              Apply changes…
            </Button>
            <Button
              variant="ghost"
              disabled={!dirty}
              onClick={() => {
                setForm(d.settings);
                setRoutesText(d.settings.advertiseRoutes.join(", "));
              }}
            >
              Discard
            </Button>
          </Actions>
          <ApplyNote effect="Only the settings you changed are sent to Tailscale, and they take effect at once." persist="Kept across restarts." />
        </Card>
      )}

      <PackageCard
        title="Tailscale package"
        queryKey={KEY}
        job={d.job}
        packages={[{ name: "tailscale-tiny", installed: d.package?.name === "tailscale-tiny" ? d.package.version : null, why: "A small build of Tailscale made for this gateway" }]}
      />
      {guard.modal}
    </div>
  );
}
