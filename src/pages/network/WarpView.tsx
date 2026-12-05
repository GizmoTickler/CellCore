import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../../lib/api";
import { isCancelled } from "../../lib/disruptive";
import { formatBytes } from "../../lib/utils";
import { Badge, Button, Callout, Card, CardHeader, Cols, DataTable, Field, Input, KV, KVGrid, LoadError, Skeleton, StateWord, Switch, Tabs, type Column } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { useWsStore } from "../../stores/ws-store";
import { errText, useGuarded } from "../admin/shared";
import { Actions, ApplyNote, ChoiceList } from "./shared";
import { GroupHeading, PackageCard, SecretInput, Verdict } from "./VpnParts";
import { CloudflaredView } from "./CloudflaredView";
import { VPN, ageText, vpnPost, vpnPostGuarded, type WarpMode, type WarpStatus, type WgcfAccount } from "./vpn-api";

const KEY = ["vpn", "warp"];

const MODES: Array<{ id: WarpMode; title: string; body: string }> = [
  { id: "off", title: "Nothing", body: "Nothing is sent through Cloudflare, even while the tunnel is up." },
  {
    id: "modem",
    title: "This modem only",
    body: "The modem's own traffic (notifications, updates, time sync) goes through Cloudflare. Forwarded LAN traffic is untouched.",
  },
  {
    id: "lan",
    title: "Everything, including LAN clients",
    body: "Also sends all LAN traffic this modem forwards, including any downstream router's failover traffic, through Cloudflare.",
  },
];

function verdict(d: WarpStatus) {
  const i = d.interface;
  if (!d.account.kind) return { title: "Not set up", body: "Register a free WARP device or enroll this modem in your Zero Trust organization.", tone: "muted" as const };
  if (!i.installed) return { title: "Ready to install", body: "The account is ready. Install the tunnel to create the WireGuard interface.", tone: "warn" as const };
  if (!i.devicePresent) return { title: "Tunnel off", body: "The WARP interface is installed but down. Traffic uses the normal cellular path.", tone: "muted" as const };
  if (d.policy.mode !== "off" && d.policy.failingBack)
    return { title: "Using cellular", body: "The tunnel is not answering, so traffic fell back to the normal cellular path. It switches back once Cloudflare answers.", tone: "bad" as const };
  if (i.handshakeAge == null) return { title: "Connecting", body: "Waiting for the first handshake with Cloudflare.", tone: "warn" as const };
  return {
    title: "Connected",
    body: d.policy.mode === "off" ? "The tunnel is up, but routing is off: nothing is sent through it yet." : "Traffic is going through Cloudflare as configured below.",
    tone: "good" as const,
  };
}

export function WarpView() {
  const internals = useWsStore((s) => s.internals);
  const cfPresent = Boolean(internals?.cloudflaredPresent || internals?.cloudflaredRunning);
  const cfUp = Boolean(internals?.cloudflaredUp);
  const cfHa = internals?.cloudflaredHaConnections ?? 0;

  const [pane, setPane] = useState<"tunnel" | "warp">(cfPresent ? "tunnel" : "warp");
  const userPicked = useRef(false);
  useEffect(() => {
    if (!userPicked.current && cfPresent) setPane("tunnel");
  }, [cfPresent]);

  return (
    <div>
      <Tabs
        ariaLabel="Cloudflare service"
        className="mt-2"
        options={[
          { id: "tunnel", label: "Remote access (Tunnel)", badge: cfPresent ? (cfUp ? `${cfHa} links` : "down") : undefined },
          { id: "warp", label: "Outbound VPN (WARP)" },
        ]}
        value={pane}
        onChange={(id) => {
          userPicked.current = true;
          setPane(id);
        }}
      />
      <div role="tabpanel">{pane === "tunnel" ? <CloudflaredView /> : <WarpOutboundView />}</div>
    </div>
  );
}

type WarpDevice = NonNullable<WgcfAccount["status"]>["devices"][number];
const DEVICE_COLUMNS: Array<Column<WarpDevice>> = [
  {
    id: "name",
    header: "Device",
    cell: (dv) => (
      <span className="inline-flex min-w-0 items-center gap-2">
        <span className="truncate font-[550]">{dv.name}</span>
        {dv.current && <Badge variant="info">This modem</Badge>}
      </span>
    ),
  },
  { id: "model", header: "Model", priority: 2, cell: (dv) => dv.model },
  { id: "state", header: "State", align: "right", cell: (dv) => <StateWord tone={dv.active ? "good" : "muted"}>{dv.active ? "Active" : "Inactive"}</StateWord> },
];

function WarpOutboundView() {
  const toast = useToastStore((s) => s.push);
  const qc = useQueryClient();
  const guard = useGuarded();
  const q = useQuery({ queryKey: KEY, queryFn: () => apiFetch<WarpStatus>(`${VPN}/warp`), refetchInterval: 10000 });
  const pk = useQuery({
    queryKey: ["vpn", "packages"],
    queryFn: () => apiFetch<{ packages: Array<{ name: string; installed: string | null }>; job: import("./vpn-api").PkgJobView }>(`${VPN}/packages`),
    refetchInterval: (qq) => (qq.state.data?.job?.job?.state === "running" ? 2000 : 30000),
  });
  const [acct, setAcct] = useState<WgcfAccount | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [license, setLicense] = useState("");
  const [team, setTeam] = useState("");
  const [teamToken, setTeamToken] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [useService, setUseService] = useState(false);
  const [mtu, setMtu] = useState<string>("");
  const [keepalive, setKeepalive] = useState<string>("");
  const [endpoint, setEndpoint] = useState<string>("");

  const d = q.data;
  const refresh = () => qc.invalidateQueries({ queryKey: KEY });

  async function act(tag: string, fn: () => Promise<unknown>, okMsg: string) {
    setBusy(tag);
    try {
      await fn();
      toast(okMsg, "success");
      await refresh();
    } catch (e) {
      if (!isCancelled(e)) toast("WARP: " + okMsg.toLowerCase().replace(/\.$/, "") + " failed", "error", errText(e));
    } finally {
      setBusy(null);
    }
  }

  if (q.error && !q.data) return <LoadError className="mt-6" title="Couldn't load WARP status" error={q.error} onRetry={() => q.refetch()} />;
  if (!d)
    return (
      <div className="space-y-4 py-6" aria-busy="true">
        <Skeleton className="h-7 w-48" />
        <Skeleton className="h-40 w-full" />
      </div>
    );

  const v = verdict(d);
  const i = d.interface;
  const pkgs = pk.data?.packages ?? [];
  const inst = (n: string) => pkgs.find((p) => p.name === n)?.installed ?? null;
  const replacing = !!d.account.kind;

  const register = () =>
    guard.run({
      title: replacing ? "Replace the WARP registration?" : "Register a WARP device?",
      body: (
        <p className="text-sm text-ink-2">
          {replacing
            ? "The current registration's keys are deleted and a new free WARP device is created. A WARP+ license has to be applied again."
            : "Creates a free Cloudflare WARP device for this modem (accepting Cloudflare's terms of service)."}
        </p>
      ),
      tone: "primary",
      confirmLabel: "Register",
      action: (confirm) => vpnPost("/warp/register", { confirm }),
      onDone: () => refresh(),
      success: "WARP device registered",
    });

  const enroll = () =>
    guard.run({
      title: "Enroll in Zero Trust?",
      body: (
        <div className="space-y-2 text-sm text-ink-2">
          <p>This modem joins your Cloudflare Zero Trust organization as a WireGuard device.</p>
          <p className="text-xs text-muted">
            The device profile that applies to it must use the WireGuard tunnel protocol, not MASQUE. See docs/WARP.md for the limits of this method.
          </p>
        </div>
      ),
      tone: "primary",
      confirmLabel: "Enroll",
      action: (confirm) =>
        vpnPost("/warp/teams", useService ? { team, clientId, clientSecret, confirm } : { team, teamToken, confirm }),
      onDone: () => {
        setTeamToken("");
        setClientSecret("");
        refresh();
      },
      success: "Enrolled in Zero Trust",
    });

  const setMode = (mode: WarpMode) =>
    guard.run({
      title: mode === "lan" ? "Send forwarded LAN traffic through Cloudflare?" : mode === "modem" ? "Route this modem's traffic through WARP?" : "Stop routing through WARP?",
      body:
        mode === "lan" ? (
          <div className="space-y-2 text-sm text-ink-2">
            <p>All traffic forwarded from LAN clients and any downstream router will leave through Cloudflare.</p>
            <ul className="list-disc pl-5 space-y-1">
              <li>Latency goes up by the detour through Cloudflare.</li>
              <li>Websites see a Cloudflare IP, not the carrier's. Geolocation and some logins change.</li>
              <li>The carrier's CGNAT and QoS see one tunnel instead of individual flows; inbound port forwards stop working for that traffic.</li>
              <li>If the tunnel stops answering, traffic returns to the normal cellular path within about 3 minutes.</li>
            </ul>
            {d.failoverActive && <Callout tone="warn" title="Upstream failover is active through this modem right now">Its traffic switches path the moment you confirm.</Callout>}
          </div>
        ) : (
          <p className="text-sm text-ink-2">
            {mode === "modem"
              ? "The modem's own connections go through Cloudflare. Forwarded LAN traffic stays on the normal cellular path. Health checks keep measuring the cellular link."
              : "Routing rules are removed. The tunnel may stay up but nothing is sent through it."}
          </p>
        ),
      tone: mode === "lan" ? "danger" : "primary",
      confirmLabel: "Apply",
      action: (confirm) => vpnPostGuarded("WARP routing change", "/warp/policy", { mode, confirm }, ),
      onDone: () => refresh(),
      success: "Routing updated",
    });

  const remove = () =>
    guard.run({
      title: "Remove WARP?",
      body: <p className="text-sm text-ink-2">Removes the WARP interface, its firewall zone and the routing rules. Traffic goes back to the plain cellular path. The account is kept so you can reinstall.</p>,
      confirmLabel: "Remove",
      action: (confirm) => vpnPostGuarded("WARP removal", "/warp/remove", { confirm }),
      onDone: () => refresh(),
      success: "WARP removed",
    });

  const install = () =>
    act(
      "install",
      () =>
        vpnPost("/warp/install", {
          ...(mtu ? { mtu: Number(mtu) } : {}),
          ...(keepalive ? { keepalive: Number(keepalive) } : {}),
          ...(endpoint !== "" ? { endpoint } : {}),
        }),
      i.installed ? "Tunnel settings applied" : "WARP tunnel installed"
    );

  const accountWord = d.account.kind === "teams" ? "Zero Trust" : d.account.kind ? (d.account.consumer?.licenseSet ? "WARP+" : "WARP, free plan") : "No account";

  return (
    <div>
      <Cols>
        <section>
          <CardHeader title="WARP tunnel" meta={accountWord} />
          <Verdict tone={v.tone} title={v.title}>
            {v.body}
          </Verdict>
          {d.warnings.map((w) => (
            <Callout key={w} tone="warn" className="mt-3">
              {w}
            </Callout>
          ))}
          {i.installed && (
            <>
              <KVGrid cols={2} className="mt-4">
                <KV label="Last handshake">{ageText(i.handshakeAge)}</KV>
                <KV label="Endpoint">{i.endpoint ?? "—"}</KV>
                <KV label="Received">{formatBytes(i.rxBytes ?? 0)}</KV>
                <KV label="Sent">{formatBytes(i.txBytes ?? 0)}</KV>
              </KVGrid>
              <Actions>
                {i.devicePresent ? (
                  <Button variant="secondary" loading={busy === "down"} disabled={busy !== null} onClick={() => act("down", () => vpnPostGuarded("WARP tunnel down", "/warp/connection", { action: "down" }), "Tunnel stopped")}>
                    Stop tunnel
                  </Button>
                ) : (
                  <Button variant="primary" loading={busy === "up"} disabled={busy !== null} onClick={() => act("up", () => vpnPostGuarded("WARP tunnel up", "/warp/connection", { action: "up" }), "Tunnel starting")}>
                    Start tunnel
                  </Button>
                )}
              </Actions>
            </>
          )}
        </section>

        <section>
          <CardHeader title="Account" />
          {d.account.kind === "consumer" && d.account.consumer ? (
            <KVGrid flush>
              <KV label="Plan" text>
                {d.account.consumer.licenseSet ? "WARP+" : "Free"}
              </KV>
              <KV label="Device ID">{d.account.consumer.deviceId.slice(0, 8)}…</KV>
              {acct?.status && (
                <>
                  <KV label="Account type" text>
                    {acct.status.accountType}
                  </KV>
                  <KV label="WARP+ data left">{acct.status.quota}</KV>
                </>
              )}
            </KVGrid>
          ) : d.account.kind === "teams" && d.account.teams ? (
            <KVGrid flush>
              <KV label="Team" text>
                {d.account.teams.team}
              </KV>
              <KV label="Organization" text>
                {d.account.teams.organization || "—"}
              </KV>
              <KV label="Tunnel address">{d.account.teams.addressV4}</KV>
            </KVGrid>
          ) : (
            <p className="text-sm text-ink-2">No account yet. Register a free device or enroll in your Zero Trust organization under Account setup.</p>
          )}
          {d.account.kind === "consumer" && (
            <>
              {acct?.status ? (
                <DataTable className="mt-4" caption="Devices on this WARP account" columns={DEVICE_COLUMNS} rows={acct.status.devices} rowKey={(dv) => dv.id} />
              ) : (
                <Button
                  className="mt-3"
                  size="sm"
                  variant="secondary"
                  loading={busy === "acct"}
                  disabled={busy !== null}
                  onClick={() => act("acct", async () => setAcct(await apiFetch<WgcfAccount>(`${VPN}/warp/account`)), "Account details loaded")}
                >
                  Show quota and devices
                </Button>
              )}
            </>
          )}
        </section>
      </Cols>

      <Card>
        <CardHeader title="What goes through WARP" subtitle="The normal cellular path stays the fallback: if the tunnel stops answering for 3 minutes, traffic returns to it by itself." />
        <ChoiceList ariaLabel="What goes through WARP" options={MODES} value={d.policy.mode} onPick={setMode} disabled={(id) => busy !== null || (!i.installed && id !== "off")} />
        {d.policy.mode !== "off" && (
          <p className="mt-3 text-xs text-muted">
            {d.policy.routeInstalled ? "Steering route installed." : "Steering route withdrawn while the tunnel is not answering."} {d.policy.rules.length} rules at priority {d.policy.pref}, table {d.policy.table}.
            {d.policy.failbacks > 0 && ` Fell back ${d.policy.failbacks} time${d.policy.failbacks === 1 ? "" : "s"} since the gateway service started.`}
          </p>
        )}
        <ApplyNote effect="Changes the modem's routing rules at once, after you confirm." persist="Kept across restarts." />
      </Card>

      <Card>
        <CardHeader title="Account setup" subtitle="Keys and tokens are stored on the gateway and never shown again." />
        {d.account.kind === "consumer" && (
          <Field label="WARP+ license key" hint="Upgrades the free device to WARP+." htmlFor="warp-license">
            <SecretInput id="warp-license" placeholder="xxxxxxxx-xxxxxxxx-xxxxxxxx" value={license} onChange={(e) => setLicense(e.target.value)} />
            <Button
              className="mt-2"
              size="sm"
              variant="secondary"
              loading={busy === "lic"}
              disabled={busy !== null || license.trim().length < 26}
              onClick={() =>
                act(
                  "lic",
                  async () => {
                    await vpnPost("/warp/license", { licenseKey: license.trim() });
                    setLicense("");
                  },
                  "WARP+ license applied"
                )
              }
            >
              Apply license
            </Button>
          </Field>
        )}
        <Field label={replacing ? "Replace with a new free device" : "Free or WARP+ device"} hint={replacing ? "Deletes the current registration and its keys." : "Creates a free WARP device for this modem."}>
          <Button variant={replacing ? "secondary" : "primary"} disabled={busy !== null || !d.tools.wgcf} onClick={register}>
            {replacing ? "Register again…" : "Register a device…"}
          </Button>
          {!d.tools.wgcf && <p className="mt-2 text-xs text-muted">Install wgcf under WARP packages first.</p>}
        </Field>

        <GroupHeading>Zero Trust organization</GroupHeading>
        <Field label="Team name" hint="The first part of your team domain." htmlFor="warp-team">
          <Input id="warp-team" placeholder="your-team" value={team} onChange={(e) => setTeam(e.target.value)} autoComplete="off" autoCapitalize="off" spellCheck={false} />
        </Field>
        <Field label="Use a service token" hint="Enroll without a browser, with an Access service token.">
          <Switch checked={useService} onChange={setUseService} ariaLabel="Use a service token" />
        </Field>
        {useService ? (
          <>
            <Field label="Client ID" htmlFor="warp-client-id">
              <Input id="warp-client-id" placeholder="xxxxxxxx.access" value={clientId} onChange={(e) => setClientId(e.target.value)} autoComplete="off" autoCapitalize="off" spellCheck={false} className="font-mono" />
            </Field>
            <Field label="Client secret" htmlFor="warp-client-secret">
              <SecretInput id="warp-client-secret" value={clientSecret} onChange={(e) => setClientSecret(e.target.value)} />
            </Field>
          </>
        ) : (
          <Field
            label="Enrollment link"
            hint={
              <>
                Sign in at <span className="qm-fig [overflow-wrap:anywhere]">{team || "your-team"}.cloudflareaccess.com/warp</span>, then paste the link that starts with <span className="qm-fig whitespace-nowrap">com.cloudflare.warp</span> from the success page's
                source.
              </>
            }
            htmlFor="warp-team-token"
          >
            <SecretInput id="warp-team-token" placeholder="com.cloudflare.warp://…" value={teamToken} onChange={(e) => setTeamToken(e.target.value)} />
          </Field>
        )}
        <Actions>
          <Button variant="secondary" disabled={busy !== null || !team.trim() || (useService ? !clientId || !clientSecret : !teamToken) || !d.tools.wg} onClick={enroll}>
            Enroll…
          </Button>
          {!d.tools.wg && <span className="text-xs text-muted">Needs wireguard-tools; install it under WARP packages.</span>}
        </Actions>
      </Card>

      {d.account.kind && (
        <Card>
          <CardHeader title="Tunnel settings" subtitle="Leave a field empty to keep the value shown in it." />
          <Field label="Largest packet size" hint="MTU of the tunnel, in bytes." htmlFor="warp-mtu">
            <Input id="warp-mtu" className="font-mono" inputMode="numeric" placeholder={String(i.mtu)} value={mtu} onChange={(e) => setMtu(e.target.value.replace(/\D/g, ""))} />
          </Field>
          <Field label="Keep-alive" hint="Seconds between packets that hold the tunnel open." htmlFor="warp-keepalive">
            <div className="flex items-center gap-2">
              <Input id="warp-keepalive" className="font-mono" inputMode="numeric" placeholder={String(i.keepalive)} value={keepalive} onChange={(e) => setKeepalive(e.target.value.replace(/\D/g, ""))} />
              <span className="text-xs text-muted">s</span>
            </div>
          </Field>
          <Field label="Endpoint override" hint="Empty uses the endpoint from the account." htmlFor="warp-endpoint">
            <Input id="warp-endpoint" className="font-mono" placeholder={i.endpointOverride ?? "engage.cloudflareclient.com:2408"} value={endpoint} onChange={(e) => setEndpoint(e.target.value)} autoCapitalize="off" spellCheck={false} />
          </Field>
          <Actions>
            <Button variant="primary" loading={busy === "install"} disabled={busy !== null} onClick={install}>
              {i.installed ? "Apply settings" : "Install tunnel"}
            </Button>
            {i.installed && (
              <Button variant="secondary" disabled={busy !== null} onClick={remove}>
                Remove WARP…
              </Button>
            )}
          </Actions>
          <ApplyNote
            effect="Writes the WARP interface and an outbound-only firewall zone, then reloads network and firewall. The cellular connection is not touched."
            persist="Kept across restarts; the tunnel starts at boot."
          />
        </Card>
      )}

      <PackageCard
        title="WARP packages"
        queryKey={["vpn", "packages"]}
        job={pk.data?.job}
        packages={[
          { name: "wgcf", installed: inst("wgcf"), why: "Registers free and WARP+ devices" },
          { name: "wireguard-tools", installed: inst("wireguard-tools"), why: "Tunnel statistics and Zero Trust keys" },
        ]}
      />
      {guard.modal}
    </div>
  );
}
