import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { getWarpAccount, registerWarp, setWarpLicense, setWarpTeams } from "@/lib/api";
import { Callout, QueryErrorBanner } from "@/components/ui";
import { Disclosure, Facts, JobReport, Section, SelectField, TextField } from "./parts";
import type { WarpAccountView, WarpView } from "./types";
import { packageJob, usePackages, WARP_ACCOUNT_KEY, WARP_KEY, type RunAction } from "./use-tunnels";

const REFRESH = [WARP_KEY, WARP_ACCOUNT_KEY];

export function WarpAccountSection({ data, busy, run }: { data: WarpView; busy: string | null; run: RunAction }) {
  const { account, tools } = data;
  const accQ = useQuery({
    queryKey: [...WARP_ACCOUNT_KEY, account.kind],
    queryFn: () => getWarpAccount<WarpAccountView>(),
    enabled: account.kind === "consumer",
    staleTime: 60_000,
  });
  const pkgQ = usePackages();
  const pkgJob = pkgQ.data?.job;
  const [license, setLicense] = useState("");
  const [team, setTeam] = useState("");
  const [method, setMethod] = useState("token");
  const [teamToken, setTeamToken] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");

  const details = accQ.data?.status;
  const thisDevice = details?.devices.find((d) => d.current);
  const enrollReady = team.trim() !== "" && (method === "token" ? teamToken.trim() !== "" : clientId.trim() !== "" && clientSecret.trim() !== "");

  async function enroll() {
    const cred = method === "token" ? { teamToken: teamToken.trim() } : { clientId: clientId.trim(), clientSecret: clientSecret.trim() };
    const res = await run("teams", () => setWarpTeams({ team: team.trim(), ...cred }), (r) => (r.needsInstall ? "Joined the team. Install the interface next." : "Joined the team. The tunnel uses it now."), REFRESH);
    if (!res) return;
    setTeamToken("");
    setClientId("");
    setClientSecret("");
  }

  async function applyLicense() {
    const res = await run(
      "license",
      () => setWarpLicense({ licenseKey: license.trim() }),
      (r) => (r.licenseSet === false ? "Cloudflare answered, but the license is not bound to this device" : "WARP+ license applied"),
      REFRESH
    );
    if (res) setLicense("");
  }

  return (
    <Section title="Account">
      <QueryErrorBanner title="Account details unavailable" error={accQ.error} onRetry={() => void accQ.refetch()} />
      {account.kind === "consumer" && (
        <Facts
          rows={[
            ["Type", details?.accountType || "Consumer"],
            ["WARP+ license", account.consumer?.licenseSet ? "Applied" : "Not applied"],
            ["Device ID", account.consumer?.deviceId],
            ["Device name", thisDevice?.name],
            ["Premium data", details?.premiumData],
            ["Quota", details?.quota],
            ["Devices on account", details?.devices.length],
            ["Role", details?.role],
          ]}
        />
      )}
      {account.kind === "teams" && (
        <Facts
          rows={[
            ["Type", "Zero Trust"],
            ["Team", account.teams?.team],
            ["Organization", account.teams?.organization],
            ["Device ID", account.teams?.deviceId],
            ["Tunnel address", account.teams?.addressV4],
            ["Endpoint", account.teams?.endpoint],
            ["Tunnel protocol of the team", account.teams?.tunnelProtocol],
          ]}
        />
      )}
      {!account.kind && <p className="text-xs text-muted">No WARP account on this gateway yet.</p>}

      {!tools.wgcf && (
        <Callout
          tone="info"
          title="Consumer WARP needs the wgcf package"
          action={
            <button type="button" disabled={busy != null || pkgJob?.job?.state === "running"} onClick={() => void packageJob(run, "wgcf", "install")} className="og-btn og-btn-sm">
              Install wgcf
            </button>
          }
        />
      )}
      {pkgJob?.job?.package === "wgcf" && (!tools.wgcf || pkgJob.job.state === "running") && <JobReport report={pkgJob} />}
      <button
        type="button"
        disabled={busy != null || !tools.wgcf}
        onClick={() => void run("register", () => registerWarp({}), (r) => (r.needsInstall ? "WARP device registered. Install the interface next." : "WARP device registered. The tunnel uses it now."), REFRESH)}
        className={`og-btn og-btn-sm ${account.kind ? "" : "og-btn-primary"}`}
      >
        {busy === "register" ? "Registering…" : account.kind ? "Register a new consumer device" : "Register consumer device"}
      </button>

      {account.kind === "consumer" && (
        <Disclosure title="WARP+ license">
          <TextField label="License key" value={license} onChange={setLicense} placeholder="xxxxxxxx-xxxxxxxx-xxxxxxxx" hint="Shown in the 1.1.1.1 app under account." />
          <button type="button" disabled={busy != null || !license.trim()} onClick={() => void applyLicense()} className="og-btn og-btn-primary og-btn-sm">
            Apply license
          </button>
        </Disclosure>
      )}

      <Disclosure title="Join a Zero Trust team">
        {account.kind && <p className="text-xs text-warn-ink">Joining a team replaces the current WARP registration and its keys.</p>}
        {!tools.curl && <p className="text-xs text-warn-ink">Enrollment needs curl, which is not installed.</p>}
        <TextField label="Team name" value={team} onChange={setTeam} placeholder="acme" hint="The part before .cloudflareaccess.com" />
        <SelectField
          label="Sign in with"
          value={method}
          onChange={setMethod}
          options={[["token", "Team token"], ["service", "Service token"]]}
        />
        {method === "token" ? (
          <TextField
            label="Team token"
            type="password"
            value={teamToken}
            onChange={setTeamToken}
            hint={`The com.cloudflare.warp:// link, or the token in it, from ${team.trim() || "your-team"}.cloudflareaccess.com/warp`}
          />
        ) : (
          <>
            <TextField label="Client ID" value={clientId} onChange={setClientId} hint="32 characters followed by .access" />
            <TextField label="Client secret" type="password" value={clientSecret} onChange={setClientSecret} hint="64 characters" />
          </>
        )}
        <button type="button" disabled={busy != null || !enrollReady || !tools.curl} onClick={() => void enroll()} className="og-btn og-btn-primary og-btn-sm">
          {busy === "teams" ? "Joining…" : "Join team"}
        </button>
      </Disclosure>
    </Section>
  );
}
