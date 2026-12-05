import { formatDuration } from "../../lib/utils";
import { Callout, Card, CardHeader, Cols, DataTable, EmptyState, Skeleton, StateWord, Tag, type Column, type Tone } from "../../components/ui";
import { LoadError, useAdmin } from "./shared";

interface MwanIface {
  name: string;
  status: string;
  enabled: boolean;
  up: boolean;
  uptime: number;
  score: number;
  lost: number;
  trackIps: { ip: string; status: string; latency: number; packetloss: number }[];
}
interface MwanResp {
  available: boolean;
  interfaces: MwanIface[];
  policies: { family: string; name: string; members: { interface: string; percent: number }[] }[];
  config: { id: string; type: string; options: Record<string, string | string[]> }[];
}

const STATUS: Record<string, [Tone, string]> = {
  online: ["good", "Online"],
  connecting: ["warn", "Connecting"],
  disconnecting: ["warn", "Disconnecting"],
  offline: ["bad", "Offline"],
  notracking: ["muted", "Not checked"],
  disabled: ["muted", "Off"],
};

export function MwanView() {
  const q = useAdmin<MwanResp>("/mwan3", { refetchInterval: 10000 });
  if (q.isLoading) return <Skeleton className="mt-6 h-96" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the multi-WAN status" error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const enabled = d.interfaces.filter((i) => i.enabled);
  const online = enabled.filter((i) => i.status === "online");

  const columns: Array<Column<MwanIface>> = [
    { id: "name", header: "Interface", cell: (i) => <span className={i.enabled ? "qm-fig font-[550] text-ink" : "qm-fig text-muted"}>{i.name}</span> },
    {
      id: "status",
      header: "State",
      cell: (i) => {
        const [tone, word] = STATUS[i.status] ?? ["muted", i.status];
        return <StateWord tone={tone}>{word}</StateWord>;
      },
    },
    { id: "uptime", header: "Online for", num: true, align: "right", priority: 2, cell: (i) => (i.up ? formatDuration(i.uptime) : "—") },
    { id: "score", header: "Score", num: true, align: "right", priority: 2, cell: (i) => i.score },
    { id: "lost", header: "Checks lost", num: true, align: "right", priority: 3, cell: (i) => i.lost },
    {
      id: "track",
      header: "Checked against",
      priority: 3,
      wrap: true,
      cell: (i) => (i.trackIps.length ? <span className="qm-fig text-xs text-ink-2">{i.trackIps.map((t) => `${t.ip} ${t.status}`).join(", ")}</span> : "—"),
      foldText: (i) => (i.trackIps.length ? i.trackIps.map((t) => `${t.ip} ${t.status}`).join(", ") : "—"),
    },
  ];

  return (
    <>
      <Callout className="mt-4" tone="info" title="This view only shows; it does not change anything">
        Multi-WAN (mwan3) decides which internet connection new traffic uses. The modem's own data path depends on its routing tables, so editing it here
        could take the cellular connection down.
      </Callout>
      {!d.available && (
        <Callout className="mt-3" tone="warn" title="The multi-WAN service is not answering">
          It may be stopped. The saved configuration is still shown below.
        </Callout>
      )}

      <Card>
        <CardHeader title="Connections" meta={`${online.length} of ${enabled.length} online`} />
        <DataTable caption="Multi-WAN interfaces" columns={columns} rows={d.interfaces} rowKey={(i) => i.name} empty={<EmptyState title="No interfaces are configured for multi-WAN" />} />
      </Card>

      <Cols>
        <div>
          <CardHeader title="Where new connections go" subtitle="Each policy splits traffic between its members by the share shown." />
          {d.policies.length === 0 ? (
            <EmptyState title="No policy is active" hint="The service reports no policies, usually because it is stopped." />
          ) : (
            <ul className="border-t border-rule">
              {d.policies.map((p) => (
                <li key={`${p.family}-${p.name}`} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-rule py-2">
                  <span>
                    <span className="font-[550] text-ink">{p.name}</span> <Tag>{p.family}</Tag>
                  </span>
                  {p.members.length ? (
                    <span className="qm-fig text-xs text-ink-2">{p.members.map((m) => `${m.interface} ${m.percent} %`).join(" · ")}</span>
                  ) : (
                    <StateWord tone="bad">No member is online</StateWord>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <CardHeader title="Saved configuration" meta="/etc/config/mwan3" />
          <div className="border-t border-rule">
            {d.config.map((s) => (
              <details key={s.id} className="border-b border-rule">
                <summary className="flex min-h-[40px] cursor-pointer items-center gap-2 py-1.5">
                  <span className="qm-fig font-[550] text-ink">{s.id}</span> <span className="text-xs text-muted">{s.type}</span>
                </summary>
                <dl className="mb-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
                  {Object.entries(s.options).map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="text-muted">{k}</dt>
                      <dd className="qm-fig break-all text-ink-2">{Array.isArray(v) ? v.join(" ") : v}</dd>
                    </div>
                  ))}
                </dl>
              </details>
            ))}
          </div>
        </div>
      </Cols>
    </>
  );
}
