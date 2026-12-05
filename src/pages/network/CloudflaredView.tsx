import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, apiFetch } from "../../lib/api";
import { isCancelled } from "../../lib/disruptive";
import { Button, Callout, Card, CardHeader, Checkbox, Cols, EmptyState, Field, Input, KV, KVGrid, LoadError, Modal, SegmentedTabs, Skeleton, StateWord, Switch, Tag } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { PhraseInput, errText } from "../admin/shared";
import { Actions, ApplyNote } from "./shared";
import { JobLog, RawPane, SecretInput, Verdict } from "./VpnParts";
import { VPN, vpnPost, vpnPostGuarded, type CloudflaredConfig, type CloudflaredStatus } from "./vpn-api";

const KEY = ["vpn", "cloudflared"];

const EDGE_OPTS: Array<{ id: CloudflaredConfig["edgeIpVersion"]; label: string; hint: string }> = [
  { id: "auto", label: "Auto", hint: "IPv4 and IPv6. The best default: uses IPv6 natively on 5G standalone." },
  { id: "6", label: "IPv6 only", hint: "Connects to Cloudflare over IPv6 only." },
  { id: "4", label: "IPv4 only", hint: "Connects to Cloudflare over IPv4 only." },
];

const PROTO_OPTS: Array<{ id: CloudflaredConfig["protocol"]; label: string; hint: string }> = [
  { id: "http2", label: "HTTP/2", hint: "The most reliable choice over cellular." },
  { id: "quic", label: "QUIC", hint: "Faster where the carrier passes UDP port 7844." },
  { id: "auto", label: "Auto", hint: "Tries QUIC, then falls back to HTTP/2." },
];

function verdict(d: CloudflaredStatus) {
  if (!d.installed) {
    return {
      title: "Not installed",
      body: "Install cloudflared to reach this gateway's console and SSH through Cloudflare Zero Trust.",
      tone: "muted" as const,
    };
  }
  if (!d.tokenConfigured) {
    return {
      title: "Needs a tunnel token",
      body: "Paste a Zero Trust tunnel token under Tunnel settings to connect this gateway to Cloudflare.",
      tone: "warn" as const,
    };
  }
  if (!d.service.running) {
    return {
      title: "Stopped",
      body: "The tunnel is set up, but the cloudflared service is stopped.",
      tone: "bad" as const,
    };
  }
  if (!d.metrics.connected) {
    return {
      title: "Connecting",
      body: "cloudflared is running and opening its connections to Cloudflare.",
      tone: "warn" as const,
    };
  }
  return {
    title: "Connected",
    body: `The tunnel holds ${d.metrics.haConnections} redundant connection${d.metrics.haConnections === 1 ? "" : "s"} to Cloudflare, carrying the console and SSH.`,
    tone: "good" as const,
  };
}

export function CloudflaredView() {
  const toast = useToastStore((s) => s.push);
  const qc = useQueryClient();

  const q = useQuery({
    queryKey: KEY,
    queryFn: () => apiFetch<CloudflaredStatus>(`${VPN}/cloudflared`),
    refetchInterval: (qq) => (qq.state.data?.job?.job?.state === "running" ? 2000 : 10000),
  });

  const d = q.data;
  const [busy, setBusy] = useState<string | null>(null);
  const [token, setToken] = useState("");
  const [edgeIp, setEdgeIp] = useState<CloudflaredConfig["edgeIpVersion"]>("auto");
  const [protocol, setProtocol] = useState<CloudflaredConfig["protocol"]>("http2");
  const [loopbackIp, setLoopbackIp] = useState("");
  const [autostart, setAutostart] = useState(true);
  const [dirty, setDirty] = useState(false);
  const [showLogs, setShowLogs] = useState(false);
  const [removeOpen, setRemoveOpen] = useState(false);
  const [removePhrase, setRemovePhrase] = useState("REMOVE CLOUDFLARE TUNNEL");
  const [removeServerMsg, setRemoveServerMsg] = useState<string | null>(null);
  const [removeTyped, setRemoveTyped] = useState("");
  const [delToken, setDelToken] = useState(false);
  const [delBin, setDelBin] = useState(false);

  useEffect(() => {
    if (!d || dirty) return;
    setEdgeIp(d.config.edgeIpVersion || "auto");
    setProtocol(d.config.protocol || "http2");
    setLoopbackIp(d.config.loopbackIp ?? "");
    setAutostart(d.config.autostart);
  }, [d, dirty]);

  const refresh = () => qc.invalidateQueries({ queryKey: KEY });

  async function act(tag: string, fn: () => Promise<unknown>, okMsg: string) {
    setBusy(tag);
    try {
      await fn();
      toast(okMsg, "success");
      await refresh();
    } catch (e) {
      if (!isCancelled(e)) toast(`Cloudflare Tunnel: ${okMsg.toLowerCase()} failed`, "error", errText(e));
    } finally {
      setBusy(null);
    }
  }

  if (q.error && !q.data) return <LoadError className="mt-6" title="Couldn't load the tunnel status" error={q.error} onRetry={() => q.refetch()} />;
  if (!d)
    return (
      <div className="space-y-4 py-6" aria-busy="true">
        <Skeleton className="h-7 w-48" />
        <Skeleton className="h-40 w-full" />
      </div>
    );

  const v = verdict(d);
  const job = d.job?.job;
  const jobRunning = job?.state === "running";

  const saveConfig = () =>
    act(
      "save",
      async () => {
        await vpnPost("/cloudflared/config", {
          ...(token.trim() ? { tunnelToken: token.trim() } : {}),
          edgeIpVersion: edgeIp,
          protocol,
          loopbackIp: loopbackIp.trim(),
          autostart,
        });
        setToken("");
        setDirty(false);
      },
      "Tunnel configuration saved"
    );

  const openRemoveModal = () => {
    setDelToken(false);
    setDelBin(false);
    setRemoveTyped("");
    setRemovePhrase("REMOVE CLOUDFLARE TUNNEL");
    setRemoveServerMsg(null);
    setRemoveOpen(true);
  };

  async function confirmRemove() {
    setBusy("remove");
    try {
      await vpnPostGuarded("Remove Cloudflare Tunnel", "/cloudflared/remove", {
        confirm: removeTyped.trim(),
        deleteToken: delToken,
        deleteBinary: delBin,
      });
      setRemoveOpen(false);
      setDirty(false);
      toast("Cloudflare Tunnel removed", "success");
      await refresh();
    } catch (e) {
      if (isCancelled(e)) {
        setRemoveOpen(false);
        return;
      }
      if (e instanceof ApiError && e.status === 428 && typeof e.data?.confirm === "string") {
        setRemovePhrase(e.data.confirm);
        setRemoveServerMsg(e.message);
        setRemoveTyped("");
      } else {
        toast("Remove Cloudflare Tunnel failed", "error", errText(e));
      }
    } finally {
      setBusy(null);
    }
  }

  const edgeHint = EDGE_OPTS.find((o) => o.id === edgeIp)?.hint;
  const protoHint = PROTO_OPTS.find((o) => o.id === protocol)?.hint;

  return (
    <div>
      <Cols>
        <section>
          <CardHeader title="Remote access" meta={d.version ? `cloudflared ${d.version}` : undefined} />
          <Verdict tone={v.tone} title={v.title}>
            {v.body}
          </Verdict>
          <KVGrid cols={2} className="mt-4">
            <KV label="Connections to Cloudflare">{d.metrics.haConnections}</KV>
            <KV label="Requests carried">{d.metrics.totalRequests.toLocaleString()}</KV>
            <KV label="Cloudflare sites" text={d.metrics.edgeLocations.length === 0}>
              {d.metrics.edgeLocations.length > 0 ? (
                <span className="inline-flex flex-wrap justify-end gap-1">
                  {d.metrics.edgeLocations.map((colo) => (
                    <Tag key={colo}>{colo}</Tag>
                  ))}
                </span>
              ) : (
                <span className="font-normal text-muted">—</span>
              )}
            </KV>
            <KV label="Private address">{d.config.loopbackIp ?? "—"}</KV>
          </KVGrid>
          {d.installed && (
            <Actions>
              {d.service.running ? (
                <>
                  <Button variant="secondary" loading={busy === "restart"} disabled={busy !== null} onClick={() => act("restart", () => vpnPost("/cloudflared/service", { action: "restart" }), "Tunnel restarted")}>
                    Restart
                  </Button>
                  <Button variant="secondary" loading={busy === "stop"} disabled={busy !== null} onClick={() => act("stop", () => vpnPost("/cloudflared/service", { action: "stop" }), "Tunnel stopped")}>
                    Stop
                  </Button>
                </>
              ) : (
                <Button variant="primary" loading={busy === "start"} disabled={busy !== null || !d.tokenConfigured} onClick={() => act("start", () => vpnPost("/cloudflared/service", { action: "start" }), "Tunnel started")}>
                  Start tunnel
                </Button>
              )}
              <Button variant="ghost" aria-expanded={showLogs} onClick={() => setShowLogs((s) => !s)}>
                {showLogs ? "Hide log" : `Show log (${d.logs.length})`}
              </Button>
            </Actions>
          )}
        </section>

        <section>
          <CardHeader title="Where to point the tunnel" />
          <p className="max-w-prose text-sm text-ink-2">In Cloudflare Zero Trust, point the tunnel's public hostnames at these addresses inside the gateway.</p>
          <KVGrid className="mt-3" flush>
            <KV label="Console">https://127.0.0.1:443</KV>
            <KV label="SSH">ssh://127.0.0.1:22</KV>
          </KVGrid>
          <p className="mt-3 max-w-prose text-xs text-muted">
            Turn on "No TLS Verify" for the console hostname. The tunnel dials out over cellular, so the console and SSH stay reachable even when your router or main internet line is down.
          </p>
        </section>
      </Cols>

      {showLogs && (
        <Card>
          <CardHeader title="Recent cloudflared log" meta="Last 20 lines from the system log" />
          {d.logs.length === 0 ? <EmptyState className="!py-0" title="No recent log lines" hint="cloudflared has not written to the system log lately." /> : <RawPane className="max-h-60" label="cloudflared log">{d.logs.join("\n")}</RawPane>}
        </Card>
      )}

      <Card>
        <CardHeader
          title="Tunnel settings"
          subtitle="Which hostnames the tunnel serves is managed in Cloudflare Zero Trust. Here you give the gateway its token and choose how it connects."
          meta={<StateWord tone={d.tokenConfigured ? "good" : "warn"}>{d.tokenConfigured ? "Token saved" : "No token"}</StateWord>}
        />
        <Field
          label="Tunnel token"
          hint={d.tokenConfigured ? "A token is saved and is never shown again. Paste a new one only to replace it." : "From Cloudflare Zero Trust, under Networks, Tunnels."}
          htmlFor="cf-tunnel-token"
          edited={!!token.trim()}
        >
          <SecretInput
            id="cf-tunnel-token"
            value={token}
            onChange={(e) => {
              setToken(e.target.value);
              setDirty(true);
            }}
            placeholder={d.tokenConfigured ? "Saved" : "eyJhIjoi…"}
          />
        </Field>
        <Field label="Connect over" hint={edgeHint}>
          <SegmentedTabs
            ariaLabel="IP version used to reach Cloudflare"
            stretch
            options={EDGE_OPTS.map((o) => ({ id: o.id, label: o.label }))}
            value={edgeIp}
            onChange={(id) => {
              setEdgeIp(id);
              setDirty(true);
            }}
          />
        </Field>
        <Field label="Transport" hint={protoHint}>
          <SegmentedTabs
            ariaLabel="Transport protocol"
            stretch
            options={PROTO_OPTS.map((o) => ({ id: o.id, label: o.label }))}
            value={protocol}
            onChange={(id) => {
              setProtocol(id);
              setDirty(true);
            }}
          />
        </Field>
        <Field label="Private address" hint="Optional. An unused private IPv4 address that WARP clients in your organization can use to reach the console and SSH directly." htmlFor="cf-loopback-ip">
          <Input
            id="cf-loopback-ip"
            className="font-mono"
            value={loopbackIp}
            onChange={(e) => {
              setLoopbackIp(e.target.value);
              setDirty(true);
            }}
            placeholder="10.254.224.1"
            inputMode="decimal"
            autoCapitalize="off"
            spellCheck={false}
          />
        </Field>
        <Field label="Start at boot" hint="Starts the tunnel when the gateway powers on and restarts it if it stops.">
          <Switch
            checked={autostart}
            onChange={(v) => {
              setAutostart(v);
              setDirty(true);
            }}
            ariaLabel="Start cloudflared at boot"
          />
        </Field>
        <Actions>
          <Button variant="primary" loading={busy === "save"} disabled={busy !== null || (!dirty && !token.trim())} onClick={saveConfig}>
            Save and apply
          </Button>
          {dirty && (
            <Button
              variant="ghost"
              onClick={() => {
                setDirty(false);
                setToken("");
              }}
            >
              Discard
            </Button>
          )}
          {(d.installed || d.tokenConfigured) && (
            <Button variant="secondary" className="sm:ml-auto" disabled={busy !== null} onClick={openRemoveModal}>
              Remove tunnel…
            </Button>
          )}
        </Actions>
        <ApplyNote effect="Saving restarts the tunnel with the new settings; the cellular connection is not touched." persist="Kept across restarts." />
      </Card>

      <Card>
        <CardHeader title="cloudflared program" meta={d.installed ? `Installed · ${d.version ?? "version unknown"}` : "Not installed"} />
        <p className="max-w-prose text-sm text-ink-2">
          Downloads Cloudflare's official program for this hardware (about 36 MiB) and checks that it runs before replacing the installed copy. Automatic self-updates are off, so it only changes when you update it here.
        </p>
        <Actions>
          <Button
            variant={d.installed ? "secondary" : "primary"}
            loading={jobRunning}
            disabled={busy !== null || jobRunning}
            onClick={() => act("install", () => vpnPost("/cloudflared/install", {}), d.installed ? "Update started" : "Install started")}
          >
            {jobRunning ? "Downloading" : d.installed ? "Update cloudflared" : "Install cloudflared"}
          </Button>
        </Actions>
        {job && (
          <>
            <JobLog label={`${job.action}${job.versionAfter ? ` (${job.versionAfter})` : ""}`} state={job.state} log={d.job.log} />
            {job.message && (
              <Callout tone={job.state === "failed" ? "bad" : "info"} className="mt-2">
                {job.message}
              </Callout>
            )}
          </>
        )}
      </Card>

      <Modal
        open={removeOpen}
        onClose={() => {
          if (busy !== "remove") setRemoveOpen(false);
        }}
        title="Remove Cloudflare Tunnel?"
      >
        <div className="space-y-3 text-sm text-ink-2">
          <p>Stops and disables the cloudflared service and removes its start-up script and private address. Remote access through Cloudflare ends.</p>
          <label className="qm-touch flex cursor-pointer items-center gap-2.5">
            <Checkbox checked={delToken} onChange={(e) => setDelToken(e.target.checked)} disabled={busy === "remove"} />
            <span>Also delete the stored tunnel token</span>
          </label>
          <label className="qm-touch flex cursor-pointer items-center gap-2.5">
            <Checkbox checked={delBin} onChange={(e) => setDelBin(e.target.checked)} disabled={busy === "remove"} />
            <span>Also delete the cloudflared program (about 36 MiB)</span>
          </label>
          {removeServerMsg && (
            <Callout tone="bad" role="alert">
              {removeServerMsg}
            </Callout>
          )}
          <PhraseInput phrase={removePhrase} value={removeTyped} onChange={setRemoveTyped} />
        </div>
        <div className="mt-5 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button variant="secondary" onClick={() => setRemoveOpen(false)} disabled={busy === "remove"}>
            Cancel
          </Button>
          <Button variant="danger" onClick={confirmRemove} loading={busy === "remove"} disabled={busy === "remove" || removeTyped.trim() !== removePhrase}>
            Remove tunnel
          </Button>
        </div>
      </Modal>
    </div>
  );
}
