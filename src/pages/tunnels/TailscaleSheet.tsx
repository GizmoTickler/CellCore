import { useState } from "react";
import { loginTailscale, logoutTailscale, saveTailscaleSettings, setTailscaleService } from "@/lib/api";
import { Callout, Switch } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { formatDateTime, NO_DATA } from "@/lib/format";
import { CheckField, Facts, JobReport, Section, TextField, Warnings } from "./parts";
import type { TailscaleView } from "./types";
import { packageJob, TS_KEY, useEdits, usePackages, useTunnelAction } from "./use-tunnels";

const PEERS_SHOWN = 8;
const splitList = (v: string) => v.split(/[\s,]+/).filter(Boolean);

export function TailscaleSheet({ data }: { data: TailscaleView }) {
  const { busy, run } = useTunnelAction();
  const pkgQ = usePackages();
  const [authKey, setAuthKey] = useState("");
  const [loginUrl, setLoginUrl] = useState<string | null>(null);
  const [allPeers, setAllPeers] = useState(false);

  const { service, status, capabilities: caps } = data;
  const saved = { ...data.settings, advertiseRoutes: data.settings.advertiseRoutes.join(", ") };
  const { form, set, changed, dirty, settle } = useEdits(saved);
  const missing = (flag: string) => caps.unsupported.includes(flag);
  const unsupportedHint = (flag: string) => (missing(flag) ? "Not supported by the installed Tailscale build." : undefined);

  const authUrl = status ? status.authUrl : loginUrl;
  const peers = status?.peers ?? [];
  const keyDays = status?.keyExpiry ? Math.floor((Date.parse(status.keyExpiry) - Date.now()) / 86_400_000) : null;
  const routes = splitList(form.advertiseRoutes);
  const conflict = form.exitNode.trim() !== "" && form.advertiseExitNode;
  const jobRunning = data.job?.job?.state === "running" || pkgQ.data?.job?.job?.state === "running";
  const setService = (action: string, done: string) => run("svc", () => setTailscaleService({ action }), done, [TS_KEY]);

  async function save() {
    const sent = { ...changed };
    const { advertiseRoutes, ...rest } = sent;
    const body: Record<string, unknown> = { ...rest };
    if (advertiseRoutes !== undefined) body.advertiseRoutes = splitList(advertiseRoutes);
    if (typeof body.exitNode === "string") body.exitNode = body.exitNode.trim();
    if (typeof body.hostname === "string") body.hostname = body.hostname.trim();
    const res = await run(
      "save",
      async () => {
        // Using an exit node and turning shields up each need their own typed phrase, and one
        // request can only carry one, so they are sent one after the other.
        if (body.exitNode && body.shieldsUp === true) {
          const { shieldsUp, ...first } = body;
          await saveTailscaleSettings(first);
          return saveTailscaleSettings({ shieldsUp });
        }
        return saveTailscaleSettings(body);
      },
      (r) => (r.applied === false ? "Saved. Start Tailscale and log in to apply it." : "Tailscale settings applied"),
      [TS_KEY]
    );
    if (res) settle(sent);
  }

  async function login() {
    const key = authKey.trim();
    const res = await run(
      "login",
      () => loginTailscale(key ? { authKey: key } : {}),
      (r) =>
        typeof r.reapplyError === "string"
          ? `Logged in, but the saved settings were not reapplied: ${r.reapplyError}`
          : r.backendState === "Running"
            ? "Tailscale is connected"
            : "Open the login link to approve this device",
      [TS_KEY]
    );
    if (!res) return;
    setAuthKey("");
    setLoginUrl(typeof res.authUrl === "string" ? res.authUrl : null);
  }

  return (
    <div className="space-y-4">
      <Warnings items={[...data.warnings, ...(status?.health ?? [])]} />
      {caps.unsupported.length > 0 && (
        <Callout tone="info">This Tailscale build does not support: {caps.unsupported.join(", ")}.</Callout>
      )}
      {!data.installed && (
        <Callout
          tone="info"
          title="Tailscale is not installed"
          action={
            <button type="button" disabled={busy != null || jobRunning} onClick={() => void packageJob(run, "tailscale-tiny", "install")} className="og-btn og-btn-primary og-btn-sm">
              Install
            </button>
          }
        >
          Installs the tailscale-tiny package from the signed CellCore feed.
        </Callout>
      )}
      {(!data.installed || jobRunning) && <JobReport report={pkgQ.data?.job ?? data.job} />}

      <Section title="Status">
        <Facts
          rows={[
            ["State", status?.backendState ?? (service.running ? "Starting" : "Stopped")],
            ["Version", data.package ? `${data.package.name} ${data.package.version}` : status?.version],
            ["Tailnet", status?.tailnet],
            ["DNS suffix", status?.magicDnsSuffix],
            ["Addresses", status?.selfNode?.ips.join(", ")],
            ["LAN subnet", data.lanCidr],
            ["Sign-in valid until", status ? (status.keyExpiry ? formatDateTime(Date.parse(status.keyExpiry) / 1000) : "No end") : null],
          ]}
        />
        {keyDays != null && keyDays <= 14 && (
          <Callout tone="warn" title={keyDays < 0 ? "The Tailscale sign-in has expired" : `The Tailscale sign-in ends in ${keyDays} day${keyDays === 1 ? "" : "s"}`}>
            {keyDays < 0 ? "This gateway is no longer reachable through Tailscale. Log in again." : "After that this gateway cannot be reached through Tailscale. Log in again, or turn key expiry off for it in the Tailscale admin console."}
          </Callout>
        )}
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={busy != null || !data.installed} onClick={() => void setService(service.running ? "restart" : "start", service.running ? "Tailscale restarted" : "Tailscale started")} className="og-btn og-btn-sm">
            {service.running ? "Restart" : "Start"}
          </button>
          {service.running && (
            <button type="button" disabled={busy != null} onClick={() => void setService("stop", "Tailscale stopped")} className="og-btn og-btn-sm">
              Stop
            </button>
          )}
        </div>
        <Switch
          label="Start at boot"
          description="Start Tailscale when the gateway boots."
          checked={service.enabledAtBoot}
          disabled={busy != null || !data.installed}
          onChange={(on) => void setService(on ? "enable" : "disable", on ? "Tailscale starts at boot" : "Tailscale no longer starts at boot")}
        />
      </Section>

      <Section title="Log in">
        <TextField
          label="Auth key (optional)"
          type="password"
          value={authKey}
          onChange={setAuthKey}
          placeholder="tskey-auth-…"
          hint={`Leave empty to get a login link.${data.installed && !caps.oauthKeys ? " OAuth client secrets do not work with this build." : ""}`}
        />
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={busy != null || !data.installed} onClick={() => void login()} className="og-btn og-btn-primary og-btn-sm">
            {busy === "login" ? "Logging in…" : "Log in"}
          </button>
          <button type="button" disabled={busy != null || !data.installed} onClick={() => void run("logout", () => logoutTailscale({}), "Tailscale logged out", [TS_KEY])} className="og-btn og-btn-danger og-btn-sm">
            Log out
          </button>
        </div>
        {authUrl && (
          <a href={authUrl} target="_blank" rel="noreferrer" className="block break-all font-mono text-xs text-accent-ink underline">
            {authUrl}
          </a>
        )}
      </Section>

      <Section title="Settings">
        <TextField label="Hostname" value={form.hostname} onChange={(v) => set("hostname", v)} disabled={missing("hostname")} hint={unsupportedHint("hostname") ?? "Empty uses the gateway's own name."} maxLength={63} />
        <TextField
          label="Advertised subnet routes"
          value={form.advertiseRoutes}
          onChange={(v) => set("advertiseRoutes", v)}
          disabled={missing("advertise-routes")}
          placeholder="192.168.225.0/24"
          hint={unsupportedHint("advertise-routes") ?? "IPv4 networks, separated by commas. Up to 16."}
        />
        {data.lanCidr && !routes.includes(data.lanCidr) && !missing("advertise-routes") && (
          <button type="button" onClick={() => set("advertiseRoutes", [...routes, data.lanCidr].join(", "))} className="og-btn og-btn-sm">
            Add LAN subnet {data.lanCidr}
          </button>
        )}
        <TextField
          label="Use exit node"
          value={form.exitNode}
          onChange={(v) => set("exitNode", v)}
          disabled={missing("exit-node")}
          list="ts-exit-nodes"
          error={conflict ? "A device cannot use an exit node and offer itself as one." : undefined}
          hint={unsupportedHint("exit-node") ?? (data.warpLanActive ? "WARP is routing LAN traffic. Turn that off before using an exit node." : "Device name or tailnet IP. Empty means none.")}
        />
        <datalist id="ts-exit-nodes">
          {peers.filter((p) => p.exitNodeOption).map((p) => (
            <option key={p.dnsName} value={p.hostName} />
          ))}
        </datalist>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <CheckField label="Accept routes" checked={form.acceptRoutes} onChange={(v) => set("acceptRoutes", v)} disabled={missing("accept-routes")} hint={unsupportedHint("accept-routes")} />
          <CheckField label="Offer as exit node" checked={form.advertiseExitNode} onChange={(v) => set("advertiseExitNode", v)} disabled={missing("advertise-exit-node")} hint={unsupportedHint("advertise-exit-node")} />
          <CheckField label="Tailscale SSH" checked={form.ssh} onChange={(v) => set("ssh", v)} disabled={missing("ssh")} hint={unsupportedHint("ssh")} />
          <CheckField label="Shields up" checked={form.shieldsUp} onChange={(v) => set("shieldsUp", v)} disabled={missing("shields-up")} hint={unsupportedHint("shields-up") ?? "Block incoming tailnet connections."} />
        </div>
        <div className="flex justify-end">
          <button type="button" disabled={busy != null || !dirty || conflict} onClick={() => void save()} className="og-btn og-btn-primary og-btn-sm">
            {busy === "save" ? "Saving…" : "Save settings"}
          </button>
        </div>
      </Section>

      <Section title={`Peers (${peers.length})`}>
        {peers.length === 0 && <p className="text-xs text-muted">No peers reported.</p>}
        <ul className="space-y-1.5">
          {(allPeers ? peers : peers.slice(0, PEERS_SHOWN)).map((p) => (
            <li key={p.dnsName || p.hostName} className="flex items-center justify-between gap-2 rounded-lg border border-rule bg-raised/60 px-2.5 py-1.5 text-xs">
              <div className="min-w-0">
                <div className="truncate font-mono text-ink">{p.hostName || NO_DATA}</div>
                <div className="truncate text-[11px] text-muted">
                  {[p.ips[0], p.os, p.exitNodeOption && "can be an exit node", !p.online && p.lastSeen && `seen ${formatDateTime(new Date(p.lastSeen))}`].filter(Boolean).join(" · ")}
                </div>
              </div>
              <StatusPill tone={p.exitNode ? "warn" : p.online ? "good" : "neutral"}>{p.exitNode ? "Exit node" : p.online ? "Online" : "Offline"}</StatusPill>
            </li>
          ))}
        </ul>
        {peers.length > PEERS_SHOWN && (
          <button type="button" onClick={() => setAllPeers(!allPeers)} className="og-btn og-btn-ghost og-btn-sm">
            {allPeers ? "Show fewer" : `Show all ${peers.length}`}
          </button>
        )}
      </Section>
    </div>
  );
}
