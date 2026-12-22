import { useState } from "react";
import { RefreshCw } from "lucide-react";
import { reconnectDataplane } from "@/lib/api";
import { formatWhen, NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { ScrollTableWrap, StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import type { DataplaneSnapshotView, LanRaStatus, WdsFamilySnapshot, WdsProfileSummary } from "@/types/cellcore";
import { Disclosure, Panel, Rows, SelectField } from "./form";
import { useAction } from "./use-form";

export function supervisorText(state: string | undefined): { text: string; tone: PillTone } {
  if (!state) return { text: NO_DATA, tone: "neutral" };
  if (state === "coexist-observing") return { text: "Modem firmware in control", tone: "neutral" };
  if (state === "native-connected") return { text: "Connected", tone: "good" };
  if (state === "native-waiting-registration") return { text: "Waiting for the network", tone: "warn" };
  const backoff = /^native-backoff-(\d+)s$/.exec(state);
  if (backoff) return { text: `Retrying every ${backoff[1]} s`, tone: "warn" };
  return { text: state.replace(/-/g, " "), tone: "neutral" };
}

const FAMILY_STATE: Record<string, { text: string; tone: PillTone }> = {
  connected: { text: "Connected", tone: "good" },
  observed: { text: "Seen on the interface", tone: "accent" },
  backoff: { text: "Waiting to retry", tone: "warn" },
  disconnected: { text: "Not connected", tone: "neutral" },
};

const yesNo = (v: boolean | null | undefined) => (v == null ? null : v ? "Yes" : "No");
const count = (v: number | null | undefined) => (v == null ? null : v.toLocaleString("en-US"));

function Family({ title, snap, usable, failures, v6 }: { title: string; snap: WdsFamilySnapshot | undefined; usable: boolean | null | undefined; failures: number | undefined; v6: boolean }) {
  const st = FAMILY_STATE[snap?.state ?? ""] ?? { text: snap?.state || NO_DATA, tone: "neutral" as const };
  const rt = snap?.runtime;
  const addr = v6 ? rt?.ipv6Addr : rt?.ipv4Addr;
  const len = v6 ? rt?.ipv6PrefixLen : rt?.ipv4PrefixLen;
  const dns = (v6 ? [rt?.ipv6Dns1, rt?.ipv6Dns2] : [rt?.ipv4Dns1, rt?.ipv4Dns2]).filter(Boolean).join(", ");
  return (
    <Panel title={title} aside={<StatusPill tone={st.tone} dot>{st.text}</StatusPill>} className="min-w-0">
      <Rows
        items={[
          ["Address", addr ? <span className="break-all">{`${addr}${len != null ? `/${len}` : ""}`}</span> : null],
          ["Gateway", (v6 ? rt?.ipv6Gateway : rt?.ipv4Gateway) ? <span className="break-all">{v6 ? rt?.ipv6Gateway : rt?.ipv4Gateway}</span> : null],
          ["DNS", dns ? <span className="break-all">{dns}</span> : null],
          ["MTU", rt?.mtu ?? null],
          ["Passes traffic", yesNo(usable)],
          ["Failed checks in a row", count(failures)],
        ]}
      />
      {snap?.lastError && <p className="break-words rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-warn-ink">{snap.lastError}</p>}
    </Panel>
  );
}

/** The prefix LAN devices are told to use, and whether any have asked for it. */
function lanIpv6(ra: LanRaStatus | undefined) {
  if (!ra) return null;
  if (ra.lastError) return <span className="break-words text-warn-ink">{ra.lastError}</span>;
  if (!ra.active || !ra.prefix) return "No";
  return <span className="break-all">{`${ra.prefix} · announced ${formatWhen(ra.lastSentAt)} · ${ra.solicitations} device request${ra.solicitations === 1 ? "" : "s"}`}</span>;
}

type FamilyChoice = "all" | "ipv4" | "ipv6";

export function BearerCard({ snapshot, wdsProfiles, activeProfile, profilesError, onRetryProfiles }: {
  snapshot: DataplaneSnapshotView | undefined;
  wdsProfiles: WdsProfileSummary[];
  activeProfile: number | null;
  profilesError: unknown;
  onRetryProfiles: () => void;
}) {
  const { busy, run } = useAction("Reconnect failed");
  const [family, setFamily] = useState<FamilyChoice>("all");
  const sup = supervisorText(snapshot?.supervisorState);
  const warnings = [...(snapshot?.warnings ?? []), ...(snapshot?.kernel?.tuningWarnings ?? [])];

  return (
    <StudioCard
      title="Data session"
      subtitle="The live cellular connection, one part per address family"
      badge={<StatusPill tone={sup.tone} dot>{sup.text}</StatusPill>}
    >
      {warnings.length > 0 && (
        <ul className="mb-3 space-y-1 rounded-xl border border-warn/40 bg-warn-soft p-2.5 text-xs text-warn-ink">
          {warnings.map((w) => <li key={w} className="break-words">{w}</li>)}
        </ul>
      )}
      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
        <Family title="IPv4" snap={snapshot?.wdsV4} usable={snapshot?.v4Usable} failures={snapshot?.v4ProbeFailures} v6={false} />
        <Family title="IPv6" snap={snapshot?.wdsV6} usable={snapshot?.v6Usable} failures={snapshot?.v6ProbeFailures} v6 />
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
        <Rows
          items={[
            ["Reconnect attempts", count(snapshot?.reconnectAttempts)],
            ["IPv6 shared with the LAN", lanIpv6(snapshot?.lanRa)],
            ["DNS in use", snapshot?.appliedDns?.length ? <span className="break-all">{snapshot.appliedDns.join(", ")}</span> : null],
            ["Dropped by the modem (up / down)", snapshot?.wdsTxDrops == null && snapshot?.wdsRxDrops == null ? null : `${count(snapshot?.wdsTxDrops) ?? NO_DATA} / ${count(snapshot?.wdsRxDrops) ?? NO_DATA}`],
            ["Overflows (up / down)", snapshot?.wdsTxOverflows == null && snapshot?.wdsRxOverflows == null ? null : `${count(snapshot?.wdsTxOverflows) ?? NO_DATA} / ${count(snapshot?.wdsRxOverflows) ?? NO_DATA}`],
            ["Updated", formatWhen(snapshot?.updatedAt)],
          ]}
        />
        <div className="flex items-end gap-2">
          <SelectField className="flex-1" label="Reconnect" value={family} onChange={(f) => setFamily(f as FamilyChoice)} options={[["all", "IPv4 and IPv6"], ["ipv4", "IPv4 only"], ["ipv6", "IPv6 only"]]} />
          <button type="button" disabled={busy != null} onClick={() => void run("reconnect", () => reconnectDataplane({ family }), "Reconnect requested", ["dataplane-status"])} className="og-btn og-btn-sm mb-0.5">
            <RefreshCw className="h-3.5 w-3.5" aria-hidden />
            {busy ? "Reconnecting…" : "Reconnect"}
          </button>
        </div>
      </div>

      <div className="mt-3">
        <Disclosure title="Data profiles in the modem" note={`${wdsProfiles.length}`}>
          <QueryErrorBanner title="Modem data profiles unavailable" error={profilesError} onRetry={onRetryProfiles} />
          {wdsProfiles.length === 0 ? (
            <p className="text-xs text-muted">None reported yet.</p>
          ) : (
            <ScrollTableWrap label="Modem data profiles">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-rule bg-fill/60 text-muted">
                  <tr>{["Number", "APN", "Name", "Type", "Sign-in", "CID"].map((h) => <th key={h} scope="col" className="whitespace-nowrap px-2.5 py-1.5 font-medium">{h}</th>)}</tr>
                </thead>
                <tbody className="divide-y divide-rule font-mono text-ink">
                  {wdsProfiles.map((p) => (
                    <tr key={p.index}>
                      <td className="whitespace-nowrap px-2.5 py-1.5">{p.index}{p.index === activeProfile && <> <StatusPill tone="good">Chosen</StatusPill></>}</td>
                      <td className="px-2.5 py-1.5">{p.apn || NO_DATA}</td>
                      <td className="px-2.5 py-1.5">{p.name || NO_DATA}</td>
                      <td className="px-2.5 py-1.5">{p.pdpType ?? NO_DATA}</td>
                      <td className="px-2.5 py-1.5">{p.auth ?? NO_DATA}{p.username ? ` (${p.username}${p.hasPassword ? ", password set" : ""})` : ""}</td>
                      <td className="px-2.5 py-1.5">{p.cid ?? NO_DATA}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollTableWrap>
          )}
          <p className="text-[11px] text-muted">Choose which one the gateway uses under LAN and passthrough, Data connection.</p>
        </Disclosure>
      </div>
    </StudioCard>
  );
}
