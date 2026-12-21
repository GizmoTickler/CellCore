import { useState } from "react";
import { installCloudflared, removeCloudflared, saveCloudflaredConfig, setCloudflaredService } from "@/lib/api";
import { Callout, Switch } from "@/components/ui";
import { CheckField, DangerAction, Disclosure, Facts, JobReport, LogLines, Section, SelectField, TextField } from "./parts";
import type { CloudflaredView } from "./types";
import { CF_KEY, useEdits, useTunnelAction } from "./use-tunnels";

/** Compares dotted version numbers: negative when `a` is older than `b`. */
function compareVersions(a: string, b: string): number {
  const [x, y] = [a, b].map((v) => v.split(/[.-]/).map((n) => Number.parseInt(n, 10) || 0));
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

export function CloudflaredSheet({ data }: { data: CloudflaredView }) {
  const { busy, run } = useTunnelAction();
  const [token, setToken] = useState("");
  const [deleteToken, setDeleteToken] = useState(false);
  const [deleteBinary, setDeleteBinary] = useState(false);
  const { service, metrics, config } = data;
  const { form, set, changed, dirty, settle } = useEdits({
    protocol: config.protocol,
    edgeIpVersion: config.edgeIpVersion,
    loopbackIp: config.loopbackIp ?? "",
  });
  const jobRunning = data.job?.job?.state === "running";
  const age = data.version ? compareVersions(data.version, data.approvedVersion) : null;

  const act = (key: string, action: string, done: string) => run(key, () => setCloudflaredService({ action }), done, [CF_KEY]);
  const install = () => run("install", () => installCloudflared({}), data.installed ? "cloudflared upgrade started" : "cloudflared install started", [CF_KEY]);

  async function setBoot(on: boolean) {
    const done = on ? "cloudflared starts at boot" : "cloudflared no longer starts at boot";
    // The service route needs the binary; before it is installed the choice is stored in the config.
    if (data.installed) await act("boot", on ? "enable" : "disable", done);
    else await run("boot", () => saveCloudflaredConfig({ autostart: on }), done, [CF_KEY]);
  }

  async function save() {
    const sent = { ...changed };
    const newToken = token.trim();
    const body: Record<string, unknown> = { ...sent, ...(newToken ? { tunnelToken: newToken } : {}) };
    if (typeof body.loopbackIp === "string") body.loopbackIp = body.loopbackIp.trim();
    const res = await run("save", () => saveCloudflaredConfig(body), (r) => (r.restarted ? "Saved. cloudflared restarted." : "cloudflared settings saved"), [CF_KEY]);
    if (!res) return;
    settle(sent);
    setToken("");
  }

  return (
    <div className="space-y-4">
      <Section title="Status">
        <Facts
          rows={[
            ["State", !data.installed ? "Not installed" : metrics.connected ? "Connected" : service.running ? "Connecting" : "Stopped"],
            ["Edge connections", service.running ? metrics.haConnections : null],
            ["Installed version", data.version],
            ["Approved version", data.approvedVersion],
            ["Edge locations", metrics.edgeLocations.join(", ")],
            ["Tunnel token", data.tokenConfigured ? "Stored" : "Not set"],
          ]}
        />
        <div className="flex flex-wrap gap-2">
          {data.installed && (
            <button type="button" disabled={busy != null} onClick={() => void act("svc", service.running ? "restart" : "start", service.running ? "cloudflared restarted" : "cloudflared started")} className="og-btn og-btn-sm">
              {service.running ? "Restart" : "Start"}
            </button>
          )}
          {service.running && (
            <button type="button" disabled={busy != null} onClick={() => void act("svc", "stop", "cloudflared stopped")} className="og-btn og-btn-sm">
              Stop
            </button>
          )}
          {(age == null || age <= 0) && (
            <button type="button" disabled={busy != null || jobRunning} onClick={() => void install()} className={`og-btn og-btn-sm ${age === 0 ? "" : "og-btn-primary"}`}>
              {jobRunning ? "Installing…" : !data.installed ? `Install ${data.approvedVersion}` : age === 0 ? "Reinstall" : `Upgrade to ${data.approvedVersion}`}
            </button>
          )}
        </div>
        {age != null && age > 0 && (
          <Callout tone="info">The installed version is newer than the one this CellCore release approves, so it is left alone.</Callout>
        )}
        <Switch
          label="Start at boot"
          description="Connect the tunnel when the gateway boots."
          checked={data.installed ? service.enabledAtBoot : config.autostart}
          disabled={busy != null}
          onChange={(on) => void setBoot(on)}
        />
      </Section>

      <JobReport report={data.job} name="cloudflared" />

      <Section title="Connection">
        <TextField
          label="Tunnel token"
          type="password"
          value={token}
          onChange={setToken}
          placeholder="eyJhIjoi…"
          hint={data.tokenConfigured ? "A token is stored. Leave empty to keep it." : "From the tunnel's install command in the Cloudflare dashboard."}
        />
        <Disclosure title="Advanced options">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <SelectField label="Protocol" value={form.protocol} onChange={(v) => set("protocol", v)} options={[["auto", "Automatic"], ["http2", "HTTP/2"], ["quic", "QUIC"]]} />
            <SelectField label="Edge IP version" value={form.edgeIpVersion} onChange={(v) => set("edgeIpVersion", v)} options={[["auto", "Automatic"], ["4", "IPv4 only"], ["6", "IPv6 only"]]} />
          </div>
          <TextField
            label="Loopback IP"
            value={form.loopbackIp}
            onChange={(v) => set("loopbackIp", v)}
            placeholder="10.254.224.1"
            hint="A private IPv4 address for reaching the gateway through WARP private routing. Empty means none."
          />
        </Disclosure>
        <div className="flex justify-end">
          <button type="button" disabled={busy != null || (!dirty && !token.trim())} onClick={() => void save()} className="og-btn og-btn-primary og-btn-sm">
            {busy === "save" ? "Saving…" : "Save"}
          </button>
        </div>
      </Section>

      <Disclosure title={`Service log (${data.logs.length} lines)`}>
        <LogLines lines={data.logs} label="cloudflared service log" />
      </Disclosure>

      {(data.installed || data.tokenConfigured) && (
        <DangerAction
          label="Remove tunnel"
          confirmLabel="Remove tunnel"
          description="Stops cloudflared and deletes its service, settings and loopback IP. Remote access through this tunnel ends."
          busy={busy === "remove"}
          disabled={jobRunning}
          onConfirm={() => run("remove", () => removeCloudflared({ deleteToken, deleteBinary }), "Cloudflare Tunnel removed", [CF_KEY])}
        >
          <CheckField label="Also delete the stored tunnel token" hint="It cannot be recovered from the gateway." checked={deleteToken} onChange={setDeleteToken} />
          <CheckField label="Also delete the cloudflared program" checked={deleteBinary} onChange={setDeleteBinary} />
        </DangerAction>
      )}
    </div>
  );
}
