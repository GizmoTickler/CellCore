import { useMemo, useState } from "react";
import { Plus } from "lucide-react";
import {
  Button,
  Callout,
  Card,
  CardHeader,
  Cols,
  DataTable,
  EmptyState,
  Input,
  KV,
  KVGrid,
  PageHeader,
  RowActions,
  Skeleton,
  StateWord,
  Switch,
  Term,
  type Column,
} from "../../components/ui";
import { maskSecretId } from "../../lib/utils";
import type { MbnProfile, QuecProfileItem } from "../../types/cellcore";
import { ConfirmModal } from "./shared";
import { FailoverWarning } from "../../components/obs";

function isPaused(p: QuecProfileItem) {
  return String(p.paused) === "1" || p.paused === true;
}

/** Quectel MBN dates come back as YYYYMMDD(+rev); show a readable date when it parses. */
function mbnDate(raw: string): string {
  const m = /^(\d{4})(\d{2})(\d{2})/.exec(raw ?? "");
  if (!m) return raw;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  if (Number.isNaN(d.getTime()) || Number(m[1]) < 2000) return raw;
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short" });
}

/** What a profile sets beyond the APN, as one line: "TTL 65 · LTE 2:4:66". */
function profileExtras(p: QuecProfileItem): string {
  const parts = [
    p.ttl && p.ttl !== "0" ? `TTL ${p.ttl}` : "",
    p.mbn_profile ? `MBN ${p.mbn_profile}` : "",
    p.lte_bands ? `LTE ${p.lte_bands}` : "",
    p.sa_nr5g_bands ? `SA ${p.sa_nr5g_bands}` : "",
    p.nsa_nr5g_bands ? `NSA ${p.nsa_nr5g_bands}` : "",
  ].filter(Boolean);
  return parts.join(" · ");
}

type Row = { p: QuecProfileItem; idx: number };

export function ProfilesView({
  loading,
  profiles,
  mbnAll,
  mbnList,
  mbnAutoOn,
  mbnQuery,
  setMbnQuery,
  busy,
  onNewProfile,
  onEditProfile,
  onDeleteProfile,
  onTogglePause,
  onToggleAutoSel,
  onSelectMbn,
}: {
  loading: boolean;
  profiles: QuecProfileItem[];
  mbnAll: MbnProfile[];
  mbnList: MbnProfile[];
  mbnAutoOn: boolean;
  mbnQuery: string;
  setMbnQuery: (v: string) => void;
  busy: string | null;
  onNewProfile: () => void;
  onEditProfile: (p: QuecProfileItem, idx: number) => void;
  onDeleteProfile: (idx: number) => Promise<void>;
  onTogglePause: (p: QuecProfileItem) => void;
  onToggleAutoSel: (next: boolean) => void;
  onSelectMbn: (name: string) => Promise<void>;
}) {
  const [confirmDelete, setConfirmDelete] = useState<{ idx: number; name: string } | null>(null);
  const [confirmMbn, setConfirmMbn] = useState<string | null>(null);

  const activeMbn = mbnAll.find((m) => m.activated) ?? null;
  const selectedMbn = mbnAll.find((m) => m.selected && !m.activated) ?? null;
  const others = mbnList.filter((m) => !m.activated);
  const rows: Row[] = useMemo(() => profiles.map((p, i) => ({ p, idx: p.index ?? i })), [profiles]);

  const profileColumns: Array<Column<Row>> = [
    {
      id: "name",
      header: "Profile",
      cell: ({ p }) => (
        <span className="flex min-w-0 flex-col py-2">
          <span className="truncate font-[550] text-ink">{p.name || "Untitled"}</span>
          <StateWord tone={isPaused(p) ? "muted" : "good"} hollow={isPaused(p)} className="text-xs">
            {isPaused(p) ? "Paused" : "Applies automatically"}
          </StateWord>
        </span>
      ),
    },
    { id: "apn", header: <Term k="apn">APN</Term>, num: true, priority: 2, foldText: ({ p }) => p.apn || "—", cell: ({ p }) => p.apn || "—" },
    {
      id: "sim",
      header: "SIM",
      num: true,
      priority: 2,
      cell: ({ p }) => (
        <>
          {maskSecretId(p.iccid)}
          {p.mobile_provider && p.mobile_provider !== "Other" && <span className="ml-2 font-sans text-xs text-muted">{p.mobile_provider}</span>}
        </>
      ),
      foldText: ({ p }) => maskSecretId(p.iccid),
    },
    { id: "ip", header: "IP", num: true, priority: 2, cell: ({ p }) => p.pdp_type || "—" },
    { id: "net", header: "Networks", num: true, priority: 2, cell: ({ p }) => p.network_type || "—" },
    {
      id: "extras",
      header: "Also sets",
      num: true,
      priority: 3,
      wrap: true,
      cell: ({ p }) => profileExtras(p) || <span className="text-muted">—</span>,
      foldText: ({ p }) => profileExtras(p) || "nothing else",
    },
  ];

  const mbnColumns: Array<Column<MbnProfile>> = [
    {
      id: "name",
      header: "Carrier profile",
      wrap: true,
      cell: (m) => (
        <span className="font-mono text-xs font-medium text-ink">
          {m.name}
          {m.selected && <span className="ml-2 font-sans text-xs font-normal text-warn-ink">Selected next</span>}
        </span>
      ),
    },
    { id: "version", header: "Version", num: true, priority: 2, cell: (m) => m.version },
    { id: "date", header: "Released", priority: 2, cell: (m) => <span className="text-ink-2">{mbnDate(m.date)}</span> },
  ];

  return (
    <>
      <PageHeader
        section="/cellular"
        sub="profiles"
        actions={
          <Button variant="primary" onClick={onNewProfile}>
            <Plus className="h-4 w-4" aria-hidden />
            New profile
          </Button>
        }
      />

      <Card>
        <CardHeader
          title="SIM profiles"
          subtitle="When the inserted SIM matches a profile, its access point, bands and TTL are applied without you doing anything."
          meta={!loading && profiles.length > 0 ? `${profiles.length} saved` : undefined}
        />
        {loading ? (
          <Skeleton className="h-28" />
        ) : (
          <DataTable
            caption="SIM profiles"
            columns={profileColumns}
            rows={rows}
            rowKey={({ p, idx }) => `${idx}-${p.iccid}`}
            empty={
              <EmptyState
                title="No profiles yet"
                hint="Create one to have the access point and bands set for you whenever this SIM is in the modem."
                action={
                  <Button onClick={onNewProfile}>
                    <Plus className="h-4 w-4" aria-hidden />
                    New profile
                  </Button>
                }
              />
            }
            rowActions={({ p, idx }) => (
              <RowActions
                subject={`profile ${p.name}`}
                actions={[
                  { label: isPaused(p) ? "Resume" : "Pause", onSelect: () => onTogglePause({ ...p, index: idx }), disabled: busy === `pause-${idx}` },
                  { label: "Edit", onSelect: () => onEditProfile(p, idx) },
                  { label: "Delete…", onSelect: () => setConfirmDelete({ idx, name: p.name }), danger: true, disabled: busy === `del-${idx}` },
                ]}
              />
            )}
          />
        )}
      </Card>

      <Cols>
        <section>
          <CardHeader
            title="Switch carrier configuration"
            subtitle="Other configurations stored in the modem. Switching re-registers the modem with the network."
            meta={`${others.length} of ${Math.max(0, mbnAll.length - (activeMbn ? 1 : 0))}`}
          />
          <Input
            value={mbnQuery}
            onChange={(e) => setMbnQuery(e.target.value)}
            placeholder="Filter by name: TMO, ATT, VZW"
            aria-label="Filter carrier configurations"
            className="mb-3 lg:max-w-xs"
            type="search"
          />
          {loading ? (
            <Skeleton className="h-40" />
          ) : (
            <div className="max-h-[420px] overflow-y-auto">
              <DataTable
                caption="Carrier configurations stored in the modem"
                columns={mbnColumns}
                rows={others}
                rowKey={(m) => `${m.index}-${m.name}`}
                empty={<EmptyState title={mbnQuery ? `Nothing matches "${mbnQuery}"` : "No other carrier configurations"} hint={mbnQuery ? "Clear the filter to see the full list." : undefined} />}
                rowActions={(m) => (
                  <Button size="sm" disabled={busy === `mbn-${m.name}`} onClick={() => setConfirmMbn(m.name)} aria-label={`Use ${m.name}`}>
                    Use
                  </Button>
                )}
              />
            </div>
          )}
        </section>

        <section>
          <CardHeader
            title="Carrier configuration in use"
            subtitle={
              <>
                The <Term k="mbn">MBN</Term> file the modem loaded for this carrier.
              </>
            }
            action={
              activeMbn && (
                <Button size="sm" onClick={() => setConfirmMbn(activeMbn.name)} disabled={busy === `mbn-${activeMbn.name}`}>
                  Re-apply
                </Button>
              )
            }
          />
          {loading ? (
            <Skeleton className="h-24" />
          ) : activeMbn ? (
            <KVGrid flush>
              <KV label="Name">{activeMbn.name}</KV>
              <KV label="Version">{activeMbn.version}</KV>
              <KV label="Released" text>
                {mbnDate(activeMbn.date)}
              </KV>
              <KV label="Slot">{activeMbn.index}</KV>
            </KVGrid>
          ) : (
            <EmptyState title="No carrier configuration is active" hint="Pick one from the list, or let the modem choose from the SIM." />
          )}
          {selectedMbn && (
            <Callout tone="warn" className="mt-3" title={`${selectedMbn.name} is selected but not loaded yet`}>
              It takes effect the next time the modem restarts its radio.
            </Callout>
          )}
          <div className="mt-4 border-t border-rule pt-4">
            <Switch
              label="Choose from the SIM"
              description="The modem loads the carrier configuration that matches the inserted SIM (MBN AutoSel). Takes effect at the next modem restart; not covered by keep-or-revert."
              checked={mbnAutoOn}
              onChange={onToggleAutoSel}
              disabled={busy === "autosel" || loading}
            />
          </div>
        </section>
      </Cols>

      <ConfirmModal
        open={confirmDelete != null}
        title="Delete this profile?"
        body={
          <p>
            <strong className="text-ink">{confirmDelete?.name || "This profile"}</strong> will be removed. The modem keeps its current settings; they are no
            longer re-applied for this SIM.
          </p>
        }
        confirmLabel="Delete profile"
        busy={confirmDelete != null && busy === `del-${confirmDelete.idx}`}
        onClose={() => setConfirmDelete(null)}
        onConfirm={async () => {
          if (!confirmDelete) return;
          const idx = confirmDelete.idx;
          setConfirmDelete(null);
          await onDeleteProfile(idx);
        }}
      />

      <ConfirmModal
        open={confirmMbn != null}
        title={activeMbn?.name === confirmMbn ? "Re-apply carrier configuration?" : "Switch carrier configuration?"}
        body={
          <>
            <FailoverWarning action="Switching carrier configuration" />
            <p>
              The gateway restarts the modem to load <strong className="font-mono text-ink">{confirmMbn}</strong>, and it re-registers with the network.
              Expect the cellular link to drop for a minute or two.
            </p>
            <p className="mt-2">
              This is applied on trial: once the modem is back and the link has had a fair chance, keep it from the bar at the bottom. If you do not, the
              previous carrier configuration is selected again and the modem restarts once more to load it.
            </p>
          </>
        }
        confirmLabel={activeMbn?.name === confirmMbn ? "Re-apply" : "Switch now"}
        tone="primary"
        busy={confirmMbn != null && busy === `mbn-${confirmMbn}`}
        onClose={() => setConfirmMbn(null)}
        onConfirm={async () => {
          if (!confirmMbn) return;
          const name = confirmMbn;
          setConfirmMbn(null);
          await onSelectMbn(name);
        }}
      />
    </>
  );
}
