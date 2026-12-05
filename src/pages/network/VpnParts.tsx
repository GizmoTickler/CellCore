import type React from "react";
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Eye, EyeOff } from "lucide-react";
import { Badge, Button, Card, CardHeader, Input, StateWord } from "../../components/ui";
import { cn } from "../../lib/utils";
import { useToastStore } from "../../stores/toast-store";
import { errText } from "../admin/shared";
import { vpnPost, type PkgJobView } from "./vpn-api";

/** Install / update one VPN package from the opkg feeds; progress of the detached job. */
export function PackageCard({
  title,
  packages,
  job,
  queryKey,
}: {
  title: string;
  packages: Array<{ name: string; installed: string | null | undefined; why: string }>;
  job: PkgJobView | undefined;
  queryKey: unknown[];
}) {
  const toast = useToastStore((s) => s.push);
  const qc = useQueryClient();
  const [busy, setBusy] = useState<string | null>(null);
  const running = job?.job?.state === "running";

  async function start(name: string, action: "install" | "upgrade") {
    setBusy(name);
    try {
      await vpnPost("/packages", { package: name, action });
      toast(`${action === "install" ? "Installing" : "Updating"} ${name}`, "info", "This runs in the background; the log below follows it.");
      await qc.invalidateQueries({ queryKey });
    } catch (e) {
      toast(`Could not start ${name}`, "error", errText(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card>
      <CardHeader title={title} meta="From the configured package feeds" />
      <ul>
        {packages.map((p) => (
          <li key={p.name} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-rule py-3 first:pt-0 last:border-0">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="qm-fig qm-fig-cell text-ink">{p.name}</span>
                {p.installed ? <Badge variant="neutral">{p.installed}</Badge> : <span className="text-xs text-muted">Not installed</span>}
              </div>
              <div className="mt-0.5 text-xs text-muted">{p.why}</div>
            </div>
            <Button size="sm" variant="secondary" loading={busy === p.name} disabled={running || busy !== null} onClick={() => start(p.name, p.installed ? "upgrade" : "install")}>
              {p.installed ? "Update" : "Install"}
            </Button>
          </li>
        ))}
      </ul>
      {job?.job && <JobLog label={`${job.job.action} ${job.job.package}`} state={job.job.state} log={job.log} />}
    </Card>
  );
}

/** The last background job: what ran, how it ended, and its output. */
export function JobLog({ label, state, log, className }: { label: string; state: string; log: string[]; className?: string }) {
  return (
    <div className={cn("mt-4", className)}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
        <span>Last job</span>
        <span className="qm-fig text-ink-2">{label}</span>
        <StateWord tone={state === "succeeded" ? "good" : state === "running" ? "info" : "bad"}>{state === "succeeded" ? "Succeeded" : state === "running" ? "Running" : "Failed"}</StateWord>
      </div>
      {log.length > 0 && <RawPane className="mt-2 max-h-48">{log.join("\n")}</RawPane>}
    </div>
  );
}

/** Mono output pane with its own scroll: logs and command output. */
export function RawPane({ children, className, label = "Output" }: { children: React.ReactNode; className?: string; label?: string }) {
  return (
    <pre tabIndex={0} aria-label={label} className={cn("qm-raw overflow-auto whitespace-pre-wrap", className)}>
      {children}
    </pre>
  );
}

/** A password field with a reveal toggle, for tokens and keys that are typed or pasted once. */
export function SecretInput({ className, ...rest }: Omit<React.InputHTMLAttributes<HTMLInputElement>, "type">) {
  const [shown, setShown] = useState(false);
  return (
    <div className="relative max-w-full lg:max-w-[280px]">
      <Input type={shown ? "text" : "password"} autoComplete="off" autoCapitalize="off" spellCheck={false} className={cn("pr-10 font-mono", className)} {...rest} />
      <span className="absolute inset-y-0 right-1 flex items-center">
        <button
          type="button"
          onClick={() => setShown((v) => !v)}
          aria-label={shown ? "Hide" : "Show"}
          aria-pressed={shown}
          className="qm-hit grid h-7 w-7 place-items-center rounded-[6px] text-muted hover:bg-fill hover:text-ink"
        >
          {shown ? <EyeOff className="h-4 w-4" aria-hidden /> : <Eye className="h-4 w-4" aria-hidden />}
        </button>
      </span>
    </div>
  );
}

/** The state of a service as a headline: a dot, the word, and one sentence under it. */
export function Verdict({ tone, title, children }: { tone: "good" | "warn" | "bad" | "muted"; title: string; children?: React.ReactNode }) {
  return (
    <div>
      <div className="flex items-center gap-2.5" aria-live="polite">
        <span className="qm-dot" data-tone={tone} data-hollow={tone === "muted" ? "" : undefined} aria-hidden />
        <span className="text-lg font-semibold tracking-[-0.012em] text-ink">{title}</span>
      </div>
      {children && <p className="mt-1.5 max-w-prose text-sm text-ink-2">{children}</p>}
    </div>
  );
}

/** A sub-heading inside a section: eyebrow over a strong rule, as in forms. */
export function GroupHeading({ children, className }: { children: React.ReactNode; className?: string }) {
  return <h3 className={cn("qm-eyebrow mt-6 border-b border-rule-strong pb-2", className)}>{children}</h3>;
}
