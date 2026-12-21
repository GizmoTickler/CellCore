import { useState } from "react";
import { runNetInterfaceAction, type NetInterface } from "@/lib/api";
import { formatBytes, formatDuration, NO_DATA } from "@/lib/format";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { Panel, Rows } from "./form";
import { useAction } from "./use-form";

/** The daemon refuses to take these down: losing them loses the console. */
const PROTECTED = new Set(["lan", "br-lan", "eth0", "lo", "loopback"]);
const REFRESH = ["net-if", "net-rt"];

const packets = (n: number | null | undefined) => (n == null ? NO_DATA : n.toLocaleString("en-US"));

export function NetInterfaces({ interfaces }: { interfaces: NetInterface[] | undefined }) {
  const { busy, run } = useAction("Interface change failed");
  const [open, setOpen] = useState<string | null>(null);
  const act = (name: string, action: "up" | "down" | "renew", done: string) =>
    void run(`${action}-${name}`, () => runNetInterfaceAction({ name, action }), done, REFRESH);

  return (
    <Panel title={`Interfaces (${interfaces?.length ?? NO_DATA})`}>
      {!interfaces ? (
        <p className="text-muted">Not loaded.</p>
      ) : (
        <ul className="space-y-1.5">
          {interfaces.map((i) => {
            const name = i.name || i.device;
            const addrs = [...i.ipv4, ...i.ipv6];
            const shown = open === name;
            return (
              <li key={name} className="rounded-lg border border-rule bg-raised/60 px-2.5 py-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0 flex-1 basis-40">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-ink">{name}</span>
                      <StatusPill tone={i.up ? "good" : "neutral"}>{i.up ? "Up" : "Down"}</StatusPill>
                    </div>
                    <div className="break-all font-mono text-[11px] text-muted">{addrs[0] ?? "No address"}{addrs.length > 1 ? ` and ${addrs.length - 1} more` : ""}</div>
                    <div className="tabular text-[11px] text-muted">In {formatBytes(i.rxBytes)}, out {formatBytes(i.txBytes)}</div>
                  </div>
                  <button type="button" aria-expanded={shown} aria-label={`${shown ? "Less about" : "Details of"} ${name}`} onClick={() => setOpen(shown ? null : name)} className="og-btn og-btn-ghost og-btn-sm">
                    {shown ? "Less" : "Details"}
                  </button>
                </div>
                {shown && (
                  <div className="mt-2 space-y-2 border-t border-rule pt-2">
                    <Rows
                      items={[
                        ["Kind", i.proto],
                        ["Kernel device", i.l3Device || i.device],
                        ["IPv4", i.ipv4.length ? <span className="break-all">{i.ipv4.join(", ")}</span> : null],
                        ["IPv6", i.ipv6.length ? <span className="break-all">{i.ipv6.join(", ")}</span> : null],
                        ["DNS", i.dns.length ? <span className="break-all">{i.dns.join(", ")}</span> : null],
                        ["Up for", i.uptime > 0 ? formatDuration(i.uptime) : null],
                        ["Packets in", packets(i.rxPackets)],
                        ["Packets out", packets(i.txPackets)],
                      ]}
                    />
                    <div className="flex justify-end gap-1.5">
                      {i.up && !PROTECTED.has(name) && (
                        <button type="button" disabled={busy != null} aria-label={`Take down ${name}`} onClick={() => act(name, "down", `${name} is down`)} className="og-btn og-btn-sm text-bad-ink">Take down</button>
                      )}
                      <button type="button" disabled={busy != null} aria-label={`${i.up ? "Renew" : "Bring up"} ${name}`} onClick={() => act(name, i.up ? "renew" : "up", i.up ? `${name} renewed` : `${name} is up`)} className="og-btn og-btn-sm">
                        {i.up ? "Renew" : "Bring up"}
                      </button>
                    </div>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}
