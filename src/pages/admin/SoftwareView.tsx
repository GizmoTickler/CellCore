import { useEffect, useMemo, useState } from "react";
import { useReconnectStore } from "../../stores/reconnect-store";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { formatBinaryBytes } from "../../lib/utils";
import { Badge, Button, Callout, Card, CardHeader, Cols, DataTable, EmptyState, Input, KV, KVGrid, Meter, Modal, SaveBar, Skeleton, StateWord, Tabs, type Column } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { ApiError, apiFetch } from "../../lib/api";
import { disruptiveFetch, isCancelled } from "../../lib/disruptive";
import { ADMIN, LoadError, Mono, Pre, TextArea, adminSend, errText, formatAgo, useAdmin, useGuarded } from "./shared";
import { formatDateTime } from "../../lib/format";

type Guard = "none" | "protected" | "blocked";
interface Installed {
  name: string;
  version: string;
  guard: Guard;
}
interface SoftwareResp {
  installed: Installed[];
  space: { totalKb: number; freeKb: number } | null;
  listsAgeSecs: number | null;
  quecmanagerDepends: string[];
}
interface Avail {
  name: string;
  version: string;
  description?: string;
}
interface SelfUpgradeState {
  active: boolean;
  phase: string;
  package: string;
  fromVersion?: string | null;
  targetVersion?: string | null;
  startedAt: number;
  updatedAt: number;
  error?: string | null;
  rolledBack?: boolean;
}
interface UpdateCheckResp {
  status: string;
  package: string;
  installedVersion: string | null;
  availableVersion: string | null;
  updateAvailable: boolean;
  listsAgeSecs: number | null;
  overlayFreeBytes: number | null;
  minOverlayBytes: number;
  state: SelfUpgradeState;
  warning?: string;
}
interface SelfUpgradeStatusResp {
  status: string;
  state: SelfUpgradeState;
  log: string[];
}

const INFO_LABEL: Record<string, string> = {
  Version: "Version",
  Status: "Status",
  Depends: "Needs",
  Size: "Download size",
  Description: "About",
  Section: "Category",
  "Installed-Time": "Installed",
};

const PHASE: Record<string, string> = {
  succeeded: "Installed",
  rolled_back: "Went back to the previous version",
  failed: "Failed",
};
const phaseWord = (p: string) => PHASE[p] ?? (p ? p[0].toUpperCase() + p.slice(1).replace(/_/g, " ") : "");

function InfoModal({ name, onClose }: { name: string | null; onClose: () => void }) {
  const q = useQuery({
    queryKey: ["admin", "software-info", name],
    queryFn: () => apiFetch<{ stanzas: Record<string, string>[] }>(`${ADMIN}/software/info?name=${encodeURIComponent(name ?? "")}`),
    enabled: !!name,
  });
  return (
    <Modal open={!!name} onClose={onClose} title={name ?? ""}>
      {q.isLoading && <Skeleton className="h-40" />}
      {q.error && <LoadError title="Couldn't load the package details" error={q.error} onRetry={() => void q.refetch()} />}
      {q.data?.stanzas.map((s, i) => (
        <dl key={i} className={i > 0 ? "mt-4 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 border-t border-rule pt-4 text-xs" : "grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-xs"}>
          {Object.entries(s)
            .filter(([k]) => k in INFO_LABEL)
            .map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-muted">{INFO_LABEL[k]}</dt>
                <dd className={k === "Description" ? "min-w-0 break-words text-ink-2" : "qm-fig min-w-0 break-words text-ink-2"}>
                  {k === "Installed-Time" ? formatDateTime(Number(v)) : k === "Size" ? formatBinaryBytes(Number(v), 1) : v}
                </dd>
              </div>
            ))}
        </dl>
      ))}
      {q.data && q.data.stanzas.length === 0 && <p className="text-muted">The package manager has no details. Refresh the package lists and try again.</p>}
    </Modal>
  );
}

function FeedsPanel() {
  const q = useAdmin<{ customPath: string; custom: string; distPath: string; dist: string }>("/software/feeds");
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const [text, setText] = useState("");
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (q.data && !dirty) setText(q.data.custom);
  }, [q.data, dirty]);

  if (q.isLoading) return <Skeleton className="h-48" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the sources" error={q.error} onRetry={() => q.refetch()} />;

  async function save() {
    setSaving(true);
    try {
      await adminSend("PUT", "/software/feeds", { content: text });
      toast("Sources saved", "success", "Refresh the package lists to read the new sources.");
      setDirty(false);
      await qc.invalidateQueries({ queryKey: ["admin", "/software/feeds"] });
    } catch (e) {
      toast("Couldn't save the sources", "error", errText(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <>
      <label htmlFor="adm-feeds" className="block text-xs font-[550] text-ink">
        Your own sources <Mono className="ml-1 font-normal text-muted">{q.data.customPath}</Mono>
      </label>
      <TextArea
        id="adm-feeds"
        rows={6}
        className="mt-1.5 font-mono text-xs leading-relaxed"
        value={text}
        spellCheck={false}
        autoCapitalize="off"
        placeholder={"# src/gz name https://example.com/packages"}
        onChange={(e) => {
          setText(e.target.value);
          setDirty(true);
        }}
        aria-describedby="adm-feeds-h"
      />
      <p id="adm-feeds-h" className="qm-field-hint !max-w-none">
        One source per line: src/gz, a short name, then the address of the package folder.
      </p>
      <details className="mt-4 border-t border-rule pt-2">
        <summary className="qm-hit cursor-pointer text-xs font-[550] text-ink-2">
          Built-in sources, shown only <Mono className="ml-1 font-normal text-muted">{q.data.distPath}</Mono>
        </summary>
        <Pre className="mt-2">{q.data.dist || "(empty)"}</Pre>
      </details>
      <SaveBar
        open={dirty}
        message="The sources have unsaved changes"
        saving={saving}
        onSave={() => void save()}
        onDiscard={() => {
          setText(q.data?.custom ?? "");
          setDirty(false);
        }}
      />
    </>
  );
}

export function SoftwareView() {
  const q = useAdmin<SoftwareResp>("/software");
  const uc = useAdmin<UpdateCheckResp>("/software/update-check");
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const guard = useGuarded();
  const [tab, setTab] = useState<"installed" | "available" | "feeds">("installed");
  const [term, setTerm] = useState("");
  const [results, setResults] = useState<{ results: Avail[]; total: number } | null>(null);
  const [searching, setSearching] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [upgradeWatch, setUpgradeWatch] = useState(false);
  const [upgradeStatus, setUpgradeStatus] = useState<SelfUpgradeStatusResp | null>(null);
  const [log, setLog] = useState<{ title: string; text: string } | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  useEffect(() => {
    if (uc.data?.state?.active) {
      setUpgradeWatch(true);
    }
  }, [uc.data?.state?.active]);

  useEffect(() => {
    if (!upgradeWatch) return;
    let alive = true;
    const poll = async () => {
      try {
        const res = await apiFetch<SelfUpgradeStatusResp>(`${ADMIN}/software/self-upgrade`, {
          skipAuthRedirect: true,
        });
        if (!alive) return;
        setUpgradeStatus(res);
        if (!res.state.active && (res.state.phase === "succeeded" || res.state.phase === "rolled_back")) {
          setUpgradeWatch(false);
          void qc.invalidateQueries({ queryKey: ["admin", "/software"] });
          void qc.invalidateQueries({ queryKey: ["admin", "/software/update-check"] });
        }
      } catch {
        // CellCore is restarting into the new version: the shared reconnect overlay (the one a
        // plain reboot uses) waits for it, reloads when it answers, and says so if it does not.
        if (!alive) return;
        alive = false;
        window.clearInterval(id);
        useReconnectStore.getState().begin({
          title: "Updating CellCore",
          detail: "CellCore is restarting into the new version. This console reloads when it answers again; if the new version fails its health check, the previous one is put back.",
          alreadyDown: true,
        });
      }
    };
    const id = window.setInterval(() => {
      void poll();
    }, 2000);
    void poll();
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, [upgradeWatch, qc]);

  const installed = useMemo(() => {
    const t = term.trim().toLowerCase();
    return (q.data?.installed ?? []).filter((p) => !t || p.name.toLowerCase().includes(t));
  }, [q.data, term]);
  const installedSet = useMemo(() => new Set((q.data?.installed ?? []).map((p) => p.name)), [q.data]);

  if (q.isLoading) return <Skeleton className="mt-6 h-96" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the installed software" error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const space = d.space;
  const usedPct = space ? 100 - (space.freeKb / Math.max(1, space.totalKb)) * 100 : 0;
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["admin", "/software"] });
    void qc.invalidateQueries({ queryKey: ["admin", "/software/update-check"] });
  };

  async function checkUpdates() {
    setCheckingUpdate(true);
    try {
      const fresh = await apiFetch<UpdateCheckResp>(`${ADMIN}/software/update-check?refresh=1`);
      qc.setQueryData(["admin", "/software/update-check"], fresh);
      toast(fresh.updateAvailable ? `Version ${fresh.availableVersion} is available` : "CellCore is up to date", "success");
    } catch (e) {
      toast("Couldn't check for updates", "error", errText(e));
    } finally {
      setCheckingUpdate(false);
    }
  }

  const startSelfUpgrade = () => {
    const ucData = uc.data;
    const has = ucData?.updateAvailable;
    guard.run({
      title: has ? `Install CellCore ${ucData?.availableVersion}?` : "Install CellCore again?",
      body: (
        <>
          <p>
            The gateway downloads the package <b className="qm-fig">{ucData?.package ?? "sdxpinn-cellcore"}</b>
            {ucData?.availableVersion ? (
              <>
                {" "}
                version <b className="qm-fig">{ucData.availableVersion}</b>
              </>
            ) : null}{" "}
            and installs it over <span className="qm-fig">{ucData?.installedVersion ?? "the current version"}</span>.
          </p>
          <ol className="list-decimal space-y-1 pl-5 text-xs text-ink-2">
            <li>This console disconnects for up to a minute while the service restarts. The cellular link stays up.</li>
            <li>If the new version does not pass its health check within 45 s, the gateway puts the previous version back by itself.</li>
            <li>Progress is shown on this page; reload once it says Installed.</li>
          </ol>
        </>
      ),
      confirmLabel: has ? "Install the update" : "Install again",
      tone: "primary",
      action: async (confirm) => {
        try {
          return await disruptiveFetch<{ status: string; targetVersion?: string }>(
            "CellCore upgrade",
            `${ADMIN}/software/self-upgrade`,
            {
              method: "POST",
              body: JSON.stringify(confirm ? { confirm } : {}),
            }
          );
        } catch (e) {
          if (isCancelled(e)) throw new Error("Cancelled, because the internet is running on this modem right now.");
          throw e;
        }
      },
      onDone: () => {
        setUpgradeWatch(true);
        toast("Installing the update", "success", "This page keeps following it while the service restarts.");
      },
    });
  };

  async function search() {
    setSearching(true);
    try {
      setResults(await apiFetch(`${ADMIN}/software/available?q=${encodeURIComponent(term.trim())}`));
    } catch (e) {
      toast("Couldn't search the packages", "error", errText(e));
    } finally {
      setSearching(false);
    }
  }

  async function updateLists() {
    setUpdating(true);
    try {
      const r = await adminSend<{ log: string }>("POST", "/software/update");
      setLog({ title: "Package lists refreshed", text: r.log });
      await refresh();
    } catch (e) {
      const text = e instanceof ApiError && typeof e.data?.log === "string" ? (e.data.log as string) : errText(e);
      setLog({ title: "Couldn't refresh the package lists", text });
    } finally {
      setUpdating(false);
    }
  }

  const opDone = (title: string) => (r: { log?: string }) => {
    setLog({ title, text: r.log ?? "" });
    setResults(null);
    void refresh();
  };

  const install = (p: Avail) =>
    guard.run({
      title: `Install ${p.name}?`,
      body: (
        <>
          <p>
            Downloads <b className="qm-fig">{p.name}</b> <span className="qm-fig">{p.version}</span> and everything it needs. <span className="qm-fig">{space ? formatBinaryBytes(space.freeKb * 1024, 0) : "An unknown amount"}</span> of
            storage is free.
          </p>
          <p className="text-xs text-muted">A package can add background services or change settings files. Packages from the general OpenWrt sources are not built for this modem's kernel, so kernel modules (kmod-*) may not load.</p>
        </>
      ),
      confirmLabel: "Install",
      tone: "primary",
      action: () => adminSend<{ log: string }>("POST", "/software/install", { name: p.name }),
      onDone: opDone(`Installed ${p.name}`),
    });

  const remove = (p: Installed) =>
    guard.run({
      title: `Remove ${p.name}?`,
      body: (
        <>
          <p>
            <b className="qm-fig">{p.name}</b> is uninstalled, with its files and any settings you have not changed.
          </p>
          {p.guard === "protected" && (
            <Callout tone="warn" title="CellCore or the modem software needs this package">
              Removing it can break this console, the network or SSH, and it cannot be undone from here.
            </Callout>
          )}
        </>
      ),
      confirmLabel: "Remove",
      action: (confirm) => adminSend<{ log: string }>("POST", "/software/remove", { name: p.name, confirm }),
      onDone: opDone(`Removed ${p.name}`),
    });

  const ucData = uc.data;
  const activeUpgrade = upgradeStatus?.state ?? (ucData?.state?.active ? ucData.state : null);
  const freeBytes = ucData?.overlayFreeBytes ?? (space ? space.freeKb * 1024 : null);
  const minBytes = ucData?.minOverlayBytes ?? 15 * 1024 * 1024;
  const spaceEnough = freeBytes === null || freeBytes >= minBytes;
  const showUpgrade = activeUpgrade && activeUpgrade.phase !== "idle";
  const upgradeDone = activeUpgrade?.phase === "succeeded";
  const upgradeBad = Boolean(activeUpgrade?.rolledBack || activeUpgrade?.error);

  const installedCols: Array<Column<Installed>> = [
    {
      id: "name",
      header: "Package",
      wrap: true,
      cell: (p) => (
        <span className="inline-flex flex-wrap items-center gap-2">
          <span className="qm-fig text-ink">{p.name}</span>
          {p.guard === "protected" && <Badge variant="warning">Needed</Badge>}
          {p.guard === "blocked" && <Badge variant="info">CellCore</Badge>}
        </span>
      ),
    },
    { id: "version", header: "Version", num: true, priority: 2, cell: (p) => p.version },
  ];
  const availCols: Array<Column<Avail>> = [
    {
      id: "name",
      header: "Package",
      wrap: true,
      cell: (p) => (
        <>
          <span className="qm-fig text-ink">{p.name}</span>
          {p.description && <span className="block max-w-[min(60vw,560px)] truncate text-xs text-muted">{p.description}</span>}
        </>
      ),
    },
    { id: "version", header: "Version", num: true, priority: 2, cell: (p) => p.version },
  ];

  return (
    <>
      <Cols first>
        <Card>
          <CardHeader
            title="CellCore"
            subtitle="This console and its service, as a package. The same update is offered under System, Updates."
            action={
              <Button size="sm" variant="ghost" onClick={() => void checkUpdates()} loading={checkingUpdate} disabled={upgradeWatch}>
                {!checkingUpdate && <RefreshCw className="h-3.5 w-3.5" aria-hidden />}
                {checkingUpdate ? "Checking…" : "Check for updates"}
              </Button>
            }
          />
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <span className="qm-fig qm-fig-lg text-ink">{ucData?.installedVersion ?? "—"}</span>
            {ucData?.updateAvailable ? (
              <StateWord tone="warn">Version {ucData.availableVersion} is available</StateWord>
            ) : ucData?.availableVersion ? (
              <StateWord tone="good">Up to date</StateWord>
            ) : (
              <StateWord tone="muted">Not checked yet</StateWord>
            )}
          </div>
          {ucData?.warning && <p className="mt-2 text-xs text-warn-ink">{ucData.warning}</p>}
          {!spaceEnough && (
            <Callout tone="bad" className="mt-3" title="Not enough free storage to update">
              <span className="qm-fig">{freeBytes != null ? formatBinaryBytes(freeBytes, 1) : "—"}</span> is free and an update needs <span className="qm-fig">{formatBinaryBytes(minBytes, 0)}</span>. Remove a package you do not
              need.
            </Callout>
          )}
          <div className="mt-3 flex flex-wrap gap-2">
            {upgradeDone ? (
              <Button variant="primary" onClick={() => window.location.reload()}>
                Reload this console
              </Button>
            ) : (
              <Button variant={ucData?.updateAvailable ? "primary" : "secondary"} onClick={startSelfUpgrade} disabled={guard.busy || !spaceEnough} loading={upgradeWatch}>
                {upgradeWatch ? "Installing…" : ucData?.updateAvailable ? `Install ${ucData.availableVersion}…` : "Install again…"}
              </Button>
            )}
          </div>
          {showUpgrade && (
            <div className="mt-4 space-y-2" aria-live="polite">
              <Callout
                tone={upgradeDone ? "good" : upgradeBad ? "bad" : "info"}
                role="status"
                title={
                  <>
                    {phaseWord(activeUpgrade.phase)}
                    {activeUpgrade.targetVersion && (
                      <span className="qm-fig ml-2 font-normal text-ink-2">
                        {activeUpgrade.fromVersion ?? "?"} to {activeUpgrade.targetVersion}
                      </span>
                    )}
                  </>
                }
              >
                {activeUpgrade.error
                  ? activeUpgrade.error
                  : upgradeDone
                      ? "Reload this console to use the new version."
                      : activeUpgrade.rolledBack
                        ? "The new version did not pass its health check, so the previous one is running again."
                        : "Keep this page open."}
              </Callout>
              {upgradeStatus?.log && upgradeStatus.log.length > 0 && <Pre className="max-h-40">{upgradeStatus.log.join("\n")}</Pre>}
            </div>
          )}
        </Card>

        <Card>
          <CardHeader title="Storage for packages" />
          {space ? (
            <>
              <div className="flex items-baseline justify-between gap-3">
                <span>
                  <span className="qm-fig qm-fig-lg text-ink">{formatBinaryBytes(space.freeKb * 1024, 1)}</span> <span className="text-xs text-muted">free</span>
                </span>
                <span className="text-xs text-muted">
                  of <span className="qm-fig">{formatBinaryBytes(space.totalKb * 1024, 0)}</span>
                </span>
              </div>
              <Meter className="mt-2" pct={usedPct} tone={usedPct > 85 ? "bad" : usedPct > 70 ? "warn" : "accent"} label="Package storage in use" />
            </>
          ) : (
            <p className="text-muted">The gateway did not report its free storage.</p>
          )}
          <KVGrid className="mt-3 border-t border-rule">
            <KV label="Installed packages">{d.installed.length}</KV>
            <KV label="Package lists" text>
              {d.listsAgeSecs == null ? <StateWord tone="warn">Not downloaded</StateWord> : `Refreshed ${formatAgo(d.listsAgeSecs)}`}
            </KV>
          </KVGrid>
          <p className="mt-2 text-xs text-muted">The lists say which packages and versions exist. They are kept in memory, so they are gone after a restart.</p>
          <Button className="mt-3" size="sm" onClick={updateLists} loading={updating}>
            {!updating && <RefreshCw className="h-3.5 w-3.5" aria-hidden />}
            {updating ? "Refreshing…" : "Refresh the package lists"}
          </Button>
        </Card>
      </Cols>

      <Tabs
        ariaLabel="Packages"
        value={tab}
        onChange={setTab}
        options={[
          { id: "installed", label: "Installed", badge: d.installed.length },
          { id: "available", label: "Available" },
          { id: "feeds", label: "Sources" },
        ]}
      />
      <Card role="tabpanel">
        {tab !== "feeds" && (
          <form
            className="mb-3 flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (tab === "available" && term.trim().length >= 2) void search();
            }}
          >
            <Input
              type="search"
              className="min-w-0 flex-1 sm:!max-w-sm"
              placeholder={tab === "installed" ? "Filter by name" : "Search by name or description"}
              value={term}
              onChange={(e) => setTerm(e.target.value)}
              aria-label={tab === "installed" ? "Filter installed packages" : "Search available packages"}
            />
            {tab === "available" && (
              <Button type="submit" disabled={term.trim().length < 2} loading={searching}>
                Search
              </Button>
            )}
          </form>
        )}

        {tab === "feeds" ? (
          <FeedsPanel />
        ) : tab === "installed" ? (
          <>
            <p className="mb-2 text-xs text-muted">
              Packages marked <b className="font-[550] text-ink-2">Needed</b> are required by CellCore or the modem software; removing one asks you to type its name.
            </p>
            <DataTable
              dense
              caption="Installed packages"
              columns={installedCols}
              rows={installed.slice(0, 400)}
              rowKey={(p) => p.name}
              empty={<EmptyState title="No installed package matches" hint="Clear the filter to see all of them." />}
              rowActions={(p) => (
                <span className="inline-flex justify-end gap-1">
                  <Button variant="ghost" size="sm" aria-label={`Details of ${p.name}`} onClick={() => setInfo(p.name)}>
                    Details
                  </Button>
                  <Button variant="ghost" destructive size="sm" aria-label={`Remove ${p.name}`} disabled={p.guard === "blocked"} title={p.guard === "blocked" ? "CellCore cannot remove itself." : undefined} onClick={() => remove(p)}>
                    Remove
                  </Button>
                </span>
              )}
              footer={installed.length > 400 ? `Showing 400 of ${installed.length}. Filter to see the rest.` : undefined}
            />
          </>
        ) : (
          <>
            {d.listsAgeSecs == null && (
              <Callout
                tone="warn"
                className="mb-3"
                title="The package lists are not downloaded yet"
                action={
                  <Button size="sm" onClick={updateLists} loading={updating}>
                    Refresh
                  </Button>
                }
              >
                Searching finds nothing until they are.
              </Callout>
            )}
            {!results ? (
              <EmptyState title="Search for a package" hint="Type at least 2 characters of a name or a description, then Search." />
            ) : (
              <DataTable
                caption="Available packages"
                columns={availCols}
                rows={results.results}
                rowKey={(p) => p.name}
                empty={<EmptyState title="Nothing found" hint="Try a shorter word, or refresh the package lists." />}
                rowActions={(p) =>
                  installedSet.has(p.name) ? (
                    <Badge variant="success">Installed</Badge>
                  ) : (
                    <Button size="sm" aria-label={`Install ${p.name}`} onClick={() => install(p)}>
                      Install
                    </Button>
                  )
                }
                footer={results.total > results.results.length ? `Showing ${results.results.length} of ${results.total}. Narrow the search to see the rest.` : undefined}
              />
            )}
          </>
        )}
      </Card>

      <InfoModal name={info} onClose={() => setInfo(null)} />
      <Modal open={!!log} onClose={() => setLog(null)} title={log?.title ?? ""} size="lg">
        <p className="mb-2 text-xs text-muted">What the package manager (opkg) reported:</p>
        <Pre>{log?.text || "(no output)"}</Pre>
      </Modal>
      {guard.modal}
    </>
  );
}
