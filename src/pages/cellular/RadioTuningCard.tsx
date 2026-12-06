import React, { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { ApiError, apiFetch } from "../../lib/api";
import { TUNING_TRIAL_NOT_COVERED, radioChangeError, tuningTrialSplit, withTuningTrial } from "../../lib/radio-trial.ts";
import { ingestRadioChange, useRevertStore } from "../../stores/revert-store";
import { disruptiveFetch, isCancelled } from "../../lib/disruptive";
import { resetAll, useDraft } from "../../lib/draft";
import { fmtSigned } from "../../lib/format.ts";
import { TIER_LABEL, metricTone, tierOf } from "../../lib/signal.ts";
import { cn } from "../../lib/utils";
import { useToastStore } from "../../stores/toast-store";
import { useWsStore } from "../../stores/ws-store";
import type { CarrierComponent } from "../../types/cellcore";
import {
  Button,
  Callout,
  Card,
  CardHeader,
  Cols,
  CopyButton,
  DataTable,
  EmptyState,
  Field,
  Figure,
  Input,
  KV,
  KVGrid,
  LoadError,
  PageHeader,
  SaveBar,
  Select,
  Skeleton,
  StateWord,
  Switch,
  Tag,
  type Column,
} from "../../components/ui";
import { FailoverWarning } from "../../components/obs";
import { ConfirmModal, RsrpCell } from "./shared";

interface CsiMetrics {
  mcs: number;
  ri: number;
  cqi: number;
  pmi: number;
}

interface TxPowerDetail {
  puschDbm: number;
  pucchDbm: number;
  maxDbm: number;
  srsDbm: number;
  headroomDb: number;
}

interface McsDetail {
  mcs: number;
  modOrder: number;
  modulation: string;
}

interface SsbBeamEntry {
  pci: number;
  beamId: number;
  servingBeamId: number;
  rsrpDbm: number;
  rsrqDb: number;
  isServing: boolean;
}

interface QosBearerEntry {
  cid: number;
  apn: string;
  qfi: number;
  fiveQi: number;
  priorityLabel: string;
}

interface AmbrEntry {
  apn: string;
  ulMbps: number;
  dlMbps: number;
}

interface AirSecurityInfo {
  rat: string;
  cipherId: number;
  cipherName: string;
  integrityId: number;
  integrityName: string;
  nullCipherAlert: boolean;
}

interface RrcStateInfo {
  rat: string;
  stateCode: number;
  stateName: string;
}

interface RadioTuningState {
  lteCaEnabled: boolean | null;
  nrCaEnabled: boolean | null;
  lte4mimoEnabled: boolean | null;
  nr4mimoEnabled: boolean | null;
  nrUl256qamFr1: boolean | null;
  nrUl256qamFr2: boolean | null;
  dssEnabled: boolean | null;
  nrdcEnabled: boolean | null;
  ratAcqOrder: string | null;
  lteCdrxEnabled: boolean | null;
  nrCdrxEnabled: boolean | null;
  rrcInactiveEnabled: boolean | null;
  dataCentric: boolean | null;
  overheatIndEnabled: boolean | null;
  lteBandPriority: string[];
  nr5gBandPriority: string[];
  nr5gPrefFreqList: string[];
  nr5gEarfcnLock: string[];
  eventA3Enabled: boolean | null;
  eventA3Offset: number | null;
  simSlot: number | null;
  simDetEnabled: boolean | null;
}

interface PhyDiagnostics {
  nr5gCsi: CsiMetrics | null;
  lteCsi: CsiMetrics | null;
  nr5gMimoLayers: number | null;
  nr5gActiveRank?: number | null;
  nr5gTxPwr: string | null;
  nr5gTxPwrDetail: TxPowerDetail | null;
  nr5gPathlossDb: number | null;
  nr5gDlMcs: McsDetail | null;
  nr5gUlMcs: McsDetail | null;
  ssbBeams: SsbBeamEntry[];
  qosBearers: QosBearerEntry[];
  ambrCaps: AmbrEntry[];
  nr5gAmbr: string | null;
  airSecurity: AirSecurityInfo | null;
  rrcState: RrcStateInfo | null;
  rrcTimeSummary?: string | null;
  cRnti: number | null;
  overheatInd: boolean | null;
  sfeEnabled: boolean | null;
}

interface TuningResp {
  status: string;
  tuning: RadioTuningState;
  phy: PhyDiagnostics;
  /** Which fields a keep-or-revert trial covers (daemon 3.0.1 and later). */
  trial?: { covered: string[]; notCovered: string[] };
}

interface TmdDeviceInfo {
  name: string;
  maxLevel: number;
  currentLevel: number;
  requestedLevel: number;
  throttling: boolean;
}

interface DspCapabilities {
  tmd: boolean;
  sar: boolean;
  smartTransmit: boolean;
  antSwitch: boolean;
  locGnss: boolean;
  wmsSms: boolean;
  timeSvc: boolean;
}

interface DspTelemetrySnapshot {
  qrtrAvailable: boolean;
  dspServiceCount: number;
  capabilities: DspCapabilities;
  sarRfState: number | null;
  sarLabel: string;
  tmdDevices: TmdDeviceInfo[];
  anyThrottling: boolean;
  updatedAt: number;
}

interface DspResp {
  status: string;
  dsp: DspTelemetrySnapshot;
}

const KEY = ["cellular-tuning"];
const DSP_KEY = ["cellular-dsp"];
const RAT_OPTIONS = ["LTE:NR5G:WCDMA", "NR5G:LTE:WCDMA", "NR5G:LTE", "LTE:NR5G"];
const DASH = <span className="text-muted">—</span>;

const DSP_CAPABILITY_LABEL: Record<keyof DspCapabilities, string> = {
  tmd: "Thermal mitigation",
  sar: "SAR",
  smartTransmit: "Smart Transmit",
  antSwitch: "Antenna switch",
  locGnss: "GNSS",
  wmsSms: "SMS",
  timeSvc: "Time",
};

function errText(e: unknown, fallback = "Request failed"): string {
  return e instanceof Error && e.message ? e.message : fallback;
}

function parseBandText(raw: string): string[] {
  return raw
    .split(/[\s,:]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const ARFCN_TOKEN_RE = /^\d+(?::(?:15|30|60|120))?$/;

function parseArfcnInput(raw: string): { valid: string[]; invalid: string[] } {
  const tokens = raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const valid: string[] = [];
  const invalid: string[] = [];
  for (const t of tokens) {
    if (ARFCN_TOKEN_RE.test(t)) valid.push(t);
    else invalid.push(t);
  }
  return { valid, invalid };
}

function pathlossWord(db: number): string {
  return db < 105 ? "low loss" : db < 125 ? "moderate loss" : "high loss, cell edge";
}

/** A value with its unit, or the no-data dash. */
function Val({ v, unit, signed = false }: { v: number | string | null | undefined; unit?: string; signed?: boolean }) {
  if (v == null || v === "") return DASH;
  return (
    <>
      {signed && typeof v === "number" ? <Figure value={v} /> : v}
      {unit && <span className="qm-unit ml-1 font-sans text-xs">{unit}</span>}
    </>
  );
}

/* ───────── Live sections: each subscribes to the store slice it draws ───────── */

const ServingCellSection = React.memo(function ServingCellSection({ phy }: { phy: PhyDiagnostics | undefined }) {
  const reported = useWsStore((s) => s.modem?.serving ?? null);
  // A serving record without a band ("-") is the modem's placeholder while it searches: no cell to describe.
  const serving = reported?.band && reported.band !== "-" ? reported : null;
  const operator = useWsStore((s) => s.modem?.operator ?? "");
  const stale = useWsStore((s) => s.stale);
  return (
    <Card>
      <CardHeader
        title="Serving cell"
        meta={
          serving ? (
            <StateWord tone={stale ? "muted" : "good"} hollow={stale}>
              {stale ? "Stale" : "Live"}
            </StateWord>
          ) : undefined
        }
      />
      {!serving ? (
        <EmptyState title="No serving cell" hint="The modem is not registered on a cell right now." />
      ) : (
        <KVGrid cols={4} flush>
          <KV label="Operator" text>
            {operator || "—"}
          </KV>
          <KV label="PLMN">
            {serving.mcc}-{serving.mnc}
          </KV>
          <KV label="RAT">{serving.rat || "—"}</KV>
          <KV label="Duplex">{serving.duplexMode || "—"}</KV>
          <KV label="Band">{serving.band || "—"}</KV>
          <KV label="ARFCN">{serving.arfcn ?? "—"}</KV>
          <KV label="PCI">{serving.pci ?? "—"}</KV>
          <KV label="Cell ID">{serving.cellId || "—"}</KV>
          <KV label="TAC">{serving.tac || "—"}</KV>
          <KV label="SCS">
            <Val v={serving.scsKhz} unit="kHz" />
          </KV>
          <KV label="DL bandwidth">
            <Val v={serving.dlBandwidthMhz} unit="MHz" />
          </KV>
          <KV label="UL bandwidth">
            <Val v={serving.ulBandwidthMhz} unit="MHz" />
          </KV>
          <KV label="RSRP">
            <Val v={serving.rsrp} unit="dBm" signed />
          </KV>
          <KV label="RSRQ">
            <Val v={serving.rsrq} unit="dB" signed />
          </KV>
          <KV label="SINR">
            <Val v={serving.sinr} unit="dB" signed />
          </KV>
          <KV label="Srxlev">
            <Val v={serving.srxlev} signed />
          </KV>
          <KV label="RRC state">{phy?.rrcState ? phy.rrcState.stateName : "—"}</KV>
          <KV label="RRC time" text>
            {phy?.rrcTimeSummary || "—"}
          </KV>
          <KV label="C-RNTI">{phy?.cRnti != null ? `0x${phy.cRnti.toString(16).toUpperCase()}` : "—"}</KV>
          <KV label="Ciphering">{phy?.airSecurity ? phy.airSecurity.cipherName : "—"}</KV>
          <KV label="Integrity">{phy?.airSecurity ? phy.airSecurity.integrityName : "—"}</KV>
          {serving.nsaNr5gBand && (
            <>
              <KV label="NSA NR band">{serving.nsaNr5gBand}</KV>
              <KV label="NSA NR ARFCN">{serving.nsaNr5gArfcn ?? "—"}</KV>
              <KV label="NSA NR PCI">{serving.nsaNr5gPci ?? "—"}</KV>
            </>
          )}
        </KVGrid>
      )}
    </Card>
  );
});

const CARRIER_COLUMNS: Array<Column<CarrierComponent>> = [
  { id: "role", header: "Role", width: "56px", cell: (c) => <Tag solid={c.role === "PCC"}>{c.role}</Tag> },
  { id: "band", header: "Band", num: true, cell: (c) => <span className="text-ink">{c.band}</span> },
  { id: "dl", header: "DL MHz", num: true, align: "right", cell: (c) => c.bandwidthMhz ?? "—" },
  { id: "layers", header: "DL layers", num: true, align: "right", cell: (c) => c.dlMimoLayers ?? "—" },
  { id: "arfcn", header: "ARFCN", num: true, priority: 2, cell: (c) => c.arfcn },
  { id: "pci", header: "PCI", num: true, priority: 2, cell: (c) => c.pci ?? "—" },
  { id: "rsrp", header: "RSRP", num: true, align: "right", priority: 3, cell: (c) => <Figure value={c.rsrp} /> },
  { id: "rsrq", header: "RSRQ", num: true, align: "right", priority: 3, cell: (c) => <Figure value={c.rsrq} /> },
  { id: "sinr", header: "SINR", num: true, align: "right", priority: 3, cell: (c) => <Figure value={c.sinr} /> },
  { id: "rssi", header: "RSSI", num: true, align: "right", priority: 3, cell: (c) => <Figure value={c.rssi} /> },
  {
    id: "ul",
    header: "Uplink",
    priority: 3,
    cell: (c) => (c.ulConfigured ? <span className="qm-fig qm-fig-cell">{c.ulBandwidthMhz != null ? `${c.ulBandwidthMhz} MHz` : "yes"}</span> : <span className="text-muted">DL only</span>),
    foldText: (c) => (c.ulConfigured ? (c.ulBandwidthMhz != null ? `${c.ulBandwidthMhz} MHz` : "yes") : "DL only"),
  },
  { id: "ull", header: "UL layers", num: true, align: "right", priority: 3, cell: (c) => c.ulMimoLayers ?? "—" },
];

const NO_CARRIERS: CarrierComponent[] = [];

const CarriersSection = React.memo(function CarriersSection() {
  const carriers = useWsStore((s) => s.modem?.carriers ?? NO_CARRIERS);
  const totalMhz = carriers.reduce((n, c) => n + (c.bandwidthMhz ?? 0), 0);
  const totalLayers = carriers.reduce((n, c) => n + (c.dlMimoLayers ?? 0), 0);
  // Many firmwares report no per-carrier signal; a column with nothing in it is left out.
  const columns = useMemo(
    () => CARRIER_COLUMNS.filter((col) => !(col.id === "rsrp" || col.id === "rsrq" || col.id === "sinr" || col.id === "rssi") || carriers.some((c) => c[col.id as "rsrp"] != null)),
    [carriers]
  );
  return (
    <Card>
      <CardHeader title="Component carriers" meta={carriers.length > 0 ? `${carriers.length} ${carriers.length === 1 ? "carrier" : "carriers"}` : undefined} />
      <DataTable
        caption="Component carriers"
        columns={columns}
        rows={carriers}
        rowKey={(c, i) => `${c.role}-${c.arfcn}-${c.pci}-${i}`}
        empty={<EmptyState title="No carriers reported" hint="The modem lists its carriers here once it is connected." />}
        footer={
          carriers.length > 1 ? (
            <>
              Aggregate <span className="qm-fig text-ink">{totalMhz} MHz</span> downlink
              {totalLayers > 0 && (
                <>
                  {" "}
                  over <span className="qm-fig text-ink">{totalLayers}</span> layers
                </>
              )}
            </>
          ) : undefined
        }
      />
    </Card>
  );
});

type ChainRow = { idx: number; rsrp: number | null; rsrq: number | null; sinr: number | null };

const CHAIN_COLUMNS: Array<Column<ChainRow>> = [
  { id: "port", header: "Chain", num: true, width: "56px", cell: (r) => <span className="text-ink">RX{r.idx}</span> },
  { id: "rsrp", header: "RSRP dBm", cell: (r) => <RsrpCell value={r.rsrp} /> },
  { id: "rsrq", header: "RSRQ", num: true, align: "right", priority: 2, cell: (r) => <Figure value={r.rsrq} /> },
  { id: "sinr", header: "SINR", num: true, align: "right", cell: (r) => <Figure value={r.sinr} /> },
  {
    id: "q",
    header: "Quality",
    cell: (r) => {
      const tier = tierOf("rsrp", r.rsrp);
      return tier ? <StateWord tone={metricTone("rsrp", r.rsrp)}>{TIER_LABEL[tier]}</StateWord> : <span className="text-muted">Idle</span>;
    },
  },
];

const ChainsSection = React.memo(function ChainsSection() {
  const mimo = useWsStore((s) => s.modem?.mimo ?? null);
  const rows: ChainRow[] = [0, 1, 2, 3].map((idx) => ({
    idx,
    rsrp: mimo?.rsrp?.[idx] ?? null,
    rsrq: mimo?.rsrq?.[idx] ?? null,
    sinr: mimo?.sinr?.[idx] ?? null,
  }));
  return (
    <section>
      {/* The daemon names a RAT even when no chain has a reading; only a measured one is labelled. */}
      <CardHeader title="Receive chains" meta={mimo?.rsrp?.some((v) => v != null) ? mimo.rat || undefined : undefined} />
      <DataTable caption="Receive chains" columns={CHAIN_COLUMNS} rows={rows} rowKey={(r) => r.idx} />
    </section>
  );
});

const RawSection = React.memo(function RawSection() {
  const raw = useWsStore((s) => s.modem?.serving?.raw ?? "");
  if (!raw) return null;
  return (
    <Card>
      <CardHeader title="Raw serving-cell response" action={<CopyButton value={raw} label="Copy" />} />
      <pre className="qm-raw max-h-48 overflow-auto whitespace-pre-wrap">{raw}</pre>
    </Card>
  );
});

/* ───────── The view ───────── */

export function RadioTuningCard() {
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const q = useQuery({
    queryKey: KEY,
    queryFn: () => apiFetch<TuningResp>("/api/v1/cellular/tuning"),
    staleTime: 15_000,
  });

  const dspQ = useQuery({
    queryKey: DSP_KEY,
    queryFn: () => apiFetch<DspResp>("/api/v1/cellular/dsp"),
    staleTime: 20_000,
  });

  const saved = q.data?.tuning;
  const phy = q.data?.phy;
  const hasCell = useWsStore((s) => Boolean(s.modem?.serving?.band && s.modem.serving.band !== "-"));
  const dsp = dspQ.data?.dsp;

  // Drafts: 15s polling/refetches never clobber edits in progress.
  const [draft, setDraft, draftD] = useDraft<RadioTuningState | null>(saved ?? null, null);
  const [ltePrioText, setLtePrioText, ltePrioD] = useDraft(saved ? saved.lteBandPriority.join(":") : null, "");
  const [nrPrioText, setNrPrioText, nrPrioD] = useDraft(saved ? saved.nr5gBandPriority.join(":") : null, "");
  const [prefFreqText, setPrefFreqText, prefFreqD] = useDraft(saved ? (saved.nr5gPrefFreqList ?? []).join(", ") : null, "");
  const [earfcnLockText, setEarfcnLockText, earfcnLockD] = useDraft(saved ? (saved.nr5gEarfcnLock ?? []).join(", ") : null, "");
  const [a3OffsetText, setA3OffsetText, a3OffsetD] = useDraft(saved ? (saved.eventA3Offset != null ? String(saved.eventA3Offset) : "") : null, "");
  const [busy, setBusy] = useState(false);
  const [confirmSimSwitch, setConfirmSimSwitch] = useState(false);
  // Keep-or-revert: cycle the radio after applying so the change is in effect (and judged) during the window.
  const [radioCycle, setRadioCycle] = useState(true);
  const trialPending = useRevertStore((s) => s.pending != null);

  function resetDraft() {
    resetAll(draftD, ltePrioD, nrPrioD, prefFreqD, earfcnLockD, a3OffsetD);
  }

  async function forceReload() {
    resetDraft();
    try {
      const fresh = await apiFetch<TuningResp>("/api/v1/cellular/tuning?refresh=1");
      qc.setQueryData(KEY, fresh);
    } catch {
      void q.refetch();
    }
    void dspQ.refetch();
  }

  const prefParsed = parseArfcnInput(prefFreqText);
  const lockParsed = parseArfcnInput(earfcnLockText);
  const hasInvalidArfcn = prefParsed.invalid.length > 0 || lockParsed.invalid.length > 0;

  function buildPatch(): Record<string, unknown> {
    if (!saved || !draft) return {};
    const patch: Record<string, unknown> = {};
    const boolKeys = [
      "lteCaEnabled",
      "nrCaEnabled",
      "lte4mimoEnabled",
      "nr4mimoEnabled",
      "nrUl256qamFr1",
      "nrUl256qamFr2",
      "dssEnabled",
      "nrdcEnabled",
      "lteCdrxEnabled",
      "nrCdrxEnabled",
      "rrcInactiveEnabled",
      "dataCentric",
      "overheatIndEnabled",
      "eventA3Enabled",
    ] as const;
    for (const k of boolKeys) {
      if (draft[k] !== null && draft[k] !== saved[k]) {
        patch[k] = draft[k];
      }
    }
    if (draft.ratAcqOrder && draft.ratAcqOrder !== saved.ratAcqOrder) {
      patch.ratAcqOrder = draft.ratAcqOrder;
    }
    const nextLte = parseBandText(ltePrioText);
    if (nextLte.join(":") !== saved.lteBandPriority.join(":")) {
      patch.lteBandPriority = nextLte;
    }
    const nextNr = parseBandText(nrPrioText);
    if (nextNr.join(":") !== saved.nr5gBandPriority.join(":")) {
      patch.nr5gBandPriority = nextNr;
    }
    if (prefParsed.invalid.length === 0 && prefParsed.valid.join(",") !== (saved.nr5gPrefFreqList ?? []).join(",")) {
      patch.nr5gPrefFreqList = prefParsed.valid;
    }
    if (lockParsed.invalid.length === 0 && lockParsed.valid.join(",") !== (saved.nr5gEarfcnLock ?? []).join(",")) {
      patch.nr5gEarfcnLock = lockParsed.valid;
    }
    const trimmedA3 = a3OffsetText.trim();
    if (trimmedA3 !== "" && Number.isInteger(Number(trimmedA3))) {
      const parsedA3 = Number(trimmedA3);
      if (parsedA3 >= 0 && parsedA3 <= 255 && parsedA3 !== saved.eventA3Offset) {
        patch.eventA3Offset = parsedA3;
      }
    }
    if (draft.simSlot != null && draft.simSlot !== saved.simSlot) {
      patch.simSlot = draft.simSlot;
    }
    return patch;
  }

  const patch = buildPatch();
  const changeCount = Object.keys(patch).length;
  const dirty = changeCount > 0;
  const simSlotChanged = patch.simSlot !== undefined;
  // What keep-or-revert covers, as the daemon lists it. A SIM switch is applied without a trial and on its own.
  const split = tuningTrialSplit(Object.keys(patch), q.data?.trial?.notCovered ?? TUNING_TRIAL_NOT_COVERED);
  const mixedUncovered = split.notCovered.length > 0 && split.onTrial.length > 0;

  async function executeApply(confirmed = false) {
    if (!dirty || hasInvalidArfcn || mixedUncovered) return;
    setBusy(true);
    try {
      const onTrial = split.notCovered.length === 0;
      const res = await disruptiveFetch<{ note?: string; unverified?: string[] }>(
        simSlotChanged ? "SIM slot switch" : "radio tuning",
        "/api/v1/cellular/tuning",
        {
          method: "POST",
          body: JSON.stringify(onTrial ? withTuningTrial(patch, radioCycle) : patch),
        },
        confirmed ? { confirmed: true } : {}
      );
      ingestRadioChange(res);
      if (onTrial && useRevertStore.getState().pending) {
        toast("Radio tuning applied on trial", "info", "Keep it from the bar at the bottom once the link looks right; otherwise it is put back by itself.");
      } else {
        toast("Radio tuning applied", "success", res.note);
      }
      await qc.invalidateQueries({ queryKey: KEY });
      resetDraft();
    } catch (e) {
      if (isCancelled(e)) return;
      if (e instanceof ApiError) {
        const r = radioChangeError(e.status, e.message, e.data);
        if (r.kind === "trial-pending") void useRevertStore.getState().refresh();
        if (e.data) ingestRadioChange(e.data);
        toast(r.kind === "other" ? "Radio tuning failed" : r.title, "error", r.detail);
      } else {
        toast("Radio tuning failed", "error", errText(e));
      }
      void qc.invalidateQueries({ queryKey: KEY });
    } finally {
      setBusy(false);
    }
  }

  function handleApplyClick() {
    if (!dirty || hasInvalidArfcn) return;
    if (simSlotChanged) {
      setConfirmSimSwitch(true);
      return;
    }
    void executeApply(false);
  }

  async function lockSarZero() {
    setBusy(true);
    try {
      await disruptiveFetch("SAR backoff override", "/api/v1/cellular/tuning", {
        method: "POST",
        body: JSON.stringify({ sarBackoffLockZero: true }),
      });
      toast("SAR RF state locked to 0 (no backoff)", "success");
      await Promise.all([qc.invalidateQueries({ queryKey: KEY }), qc.invalidateQueries({ queryKey: DSP_KEY })]);
    } catch (e) {
      if (!isCancelled(e)) toast("SAR lock failed", "error", errText(e));
    } finally {
      setBusy(false);
    }
  }

  const caSwitches = draft
    ? ([
        { key: "lteCaEnabled", label: "LTE carrier aggregation", desc: "Combine several LTE carriers for more bandwidth.", term: "disable_lte_ca" },
        { key: "nrCaEnabled", label: "5G carrier aggregation", desc: "Combine several sub-6 5G carriers.", term: "disable_nr_ca" },
        { key: "lte4mimoEnabled", label: "LTE 4×4 MIMO", desc: "Four downlink layers on LTE.", term: "dis_4mimo_enable" },
        { key: "nr4mimoEnabled", label: "5G 4×4 MIMO", desc: "Four downlink layers on 5G.", term: "" },
        { key: "nrUl256qamFr1", label: "5G uplink 256QAM", desc: "Denser uplink modulation on sub-6 when the signal allows.", term: "FR1" },
        { key: "dssEnabled", label: "Dynamic spectrum sharing", desc: "Use spectrum that a tower shares between LTE and 5G.", term: "DSS" },
        { key: "nrdcEnabled", label: "NR dual connectivity", desc: "Combine sub-6 and mmWave 5G carriers.", term: "nrdc_mode" },
      ] as const).filter((item) => draft[item.key] !== null)
    : [];

  const latencySwitches = draft
    ? ([
        { key: "lteCdrxEnabled", label: "LTE connected sleep", desc: "The radio naps between packets. Off lowers jitter on a mains-powered gateway.", term: "C-DRX" },
        { key: "nrCdrxEnabled", label: "5G connected sleep", desc: "Same for 5G. Off removes wake-up latency spikes.", term: "C-DRX" },
        { key: "rrcInactiveEnabled", label: "RRC inactive", desc: "Suspend the connection instead of releasing it, so it resumes faster.", term: "" },
        { key: "dataCentric", label: "Data-centric mode", desc: "Prefer data throughput over voice paging.", term: "ue_usage_setting" },
        { key: "overheatIndEnabled", label: "Overheat indication", desc: "Tell the network when the modem is hot so it can ease off.", term: "overheat_ind" },
      ] as const).filter((item) => draft[item.key] !== null)
    : [];

  const ratOptions = draft?.ratAcqOrder && !RAT_OPTIONS.includes(draft.ratAcqOrder) ? [draft.ratAcqOrder, ...RAT_OPTIONS] : RAT_OPTIONS;
  const txDetail = phy?.nr5gTxPwrDetail;
  const rank = phy?.nr5gActiveRank ?? phy?.nr5gMimoLayers ?? null;
  const edited = (k: keyof RadioTuningState) => Boolean(saved && draft && draft[k] !== saved[k]);

  const switchRow = (item: { key: keyof RadioTuningState; label: string; desc: string; term: string }) =>
    draft && (
      <Field
        key={item.key}
        label={
          <>
            {item.label}
            {item.term && <span className="ml-1.5 font-mono text-2xs font-normal text-muted">{item.term}</span>}
          </>
        }
        hint={item.desc}
        edited={edited(item.key)}
      >
        <Switch checked={Boolean(draft[item.key])} onChange={(next) => setDraft({ ...draft, [item.key]: next })} ariaLabel={item.label} />
      </Field>
    );

  return (
    <div className={cn(dirty && "max-lg:pb-16")}>
      <PageHeader
        section="/cellular"
        sub="tuning"
        actions={
          <Button disabled={q.isFetching || dspQ.isFetching} onClick={() => void forceReload()}>
            <RefreshCw className={cn("h-4 w-4", (q.isFetching || dspQ.isFetching) && "animate-spin")} aria-hidden />
            Refresh
          </Button>
        }
      />

      {/* Before attach (no served cell) a null cipher is the normal pre-security state, not an alarm. */}
      {phy?.airSecurity?.nullCipherAlert && hasCell && (
        <Callout tone="bad" className="mt-4" title="The radio link is not encrypted">
          The connection is up with a null cipher ({phy.airSecurity.cipherName}). Check that the serving cell and its PCI are the ones you expect.
        </Callout>
      )}

      <ServingCellSection phy={phy} />
      <CarriersSection />

      {q.error && !q.data ? (
        <LoadError className="mt-4" title="Couldn't load radio diagnostics and tuning" error={q.error} onRetry={() => void q.refetch()} />
      ) : !draft || !phy ? (
        <Skeleton className="mt-4 h-64" />
      ) : (
        <>
          <Cols>
            <section>
              <CardHeader title="Physical layer" subtitle="What the 5G link is doing right now." />
              {/* With no served cell whatever the modem still reports here is left over from the last
                  link or an attach attempt (seen on staging: "1,22,7,0,3" as TX power, MCS, pathloss). */}
              {!hasCell ? (
                <>
                  <EmptyState title="No link" hint="These readings describe the link to a serving cell. There is none right now." />
                  <KVGrid cols={2} flush>
                <KV label="Fast path (SFE)" text>
                  {phy.sfeEnabled == null ? "—" : phy.sfeEnabled ? "On" : "Off"}
                </KV>
                  </KVGrid>
                </>
              ) : (
              <KVGrid cols={2} flush>
                <KV label="UL TX power (PUSCH)">{txDetail ? <Val v={txDetail.puschDbm} unit="dBm" signed /> : <Val v={phy.nr5gTxPwr} />}</KV>
                <KV label="UL TX power max">
                  <Val v={txDetail?.maxDbm} unit="dBm" signed />
                </KV>
                <KV label="Power headroom">
                  {txDetail ? (
                    <>
                      <Val v={txDetail.headroomDb} unit="dB" signed />
                      {txDetail.headroomDb <= 2 && <span className="ml-2 font-sans text-xs text-warn-ink">near limit</span>}
                    </>
                  ) : (
                    DASH
                  )}
                </KV>
                <KV label="PUCCH power">
                  <Val v={txDetail?.pucchDbm} unit="dBm" signed />
                </KV>
                <KV label="SRS power">
                  <Val v={txDetail?.srsDbm} unit="dBm" signed />
                </KV>
                <KV label="Pathloss">
                  {phy.nr5gPathlossDb != null ? (
                    <>
                      <Val v={phy.nr5gPathlossDb} unit="dB" />
                      <span className="ml-2 font-sans text-xs text-muted">{pathlossWord(phy.nr5gPathlossDb)}</span>
                    </>
                  ) : (
                    DASH
                  )}
                </KV>
                <KV label="DL MCS">{phy.nr5gDlMcs ? `${phy.nr5gDlMcs.mcs} · ${phy.nr5gDlMcs.modulation}` : "—"}</KV>
                <KV label="UL MCS">{phy.nr5gUlMcs ? `${phy.nr5gUlMcs.mcs} · ${phy.nr5gUlMcs.modulation}` : "—"}</KV>
                <KV label="DL rank (layers)">{rank ?? "—"}</KV>
                <KV label="CQI">{phy.nr5gCsi?.cqi ?? "—"}</KV>
                <KV label="RI">{phy.nr5gCsi?.ri ?? "—"}</KV>
                <KV label="PMI">{phy.nr5gCsi?.pmi ?? "—"}</KV>
                {phy.lteCsi && (
                  <>
                    <KV label="LTE CQI">{phy.lteCsi.cqi}</KV>
                    <KV label="LTE RI / MCS">
                      {phy.lteCsi.ri} / {phy.lteCsi.mcs}
                    </KV>
                  </>
                )}
                <KV label="Session AMBR">{phy.nr5gAmbr || "—"}</KV>
                <KV label="Overheat reported" text>
                  {phy.overheatInd == null ? "—" : phy.overheatInd ? <StateWord tone="warn">Yes</StateWord> : "No"}
                </KV>
                <KV label="Fast path (SFE)" text>
                  {phy.sfeEnabled == null ? "—" : phy.sfeEnabled ? "On" : "Off"}
                </KV>
              </KVGrid>
              )}
            </section>
            <ChainsSection />
          </Cols>

          {(phy.qosBearers.length > 0 || phy.ambrCaps.length > 0) && (
            <Cols ratio="even">
              <section>
                <CardHeader title="QoS flows" subtitle="The priority class (5QI) the network gave each data session." />
                <DataTable
                  caption="QoS flows"
                  columns={[
                    { id: "apn", header: "APN", num: true, wrap: true, cell: (b: QosBearerEntry) => <span className="text-ink">{b.apn}</span> },
                    { id: "cid", header: "CID", num: true, align: "right", priority: 2, cell: (b) => b.cid },
                    { id: "qfi", header: "QFI", num: true, align: "right", priority: 2, cell: (b) => b.qfi },
                    { id: "5qi", header: "5QI", num: true, align: "right", cell: (b) => b.fiveQi },
                    { id: "prio", header: "Class", cell: (b) => <span className="text-ink-2">{b.priorityLabel}</span> },
                  ]}
                  rows={phy.qosBearers}
                  rowKey={(b) => `${b.cid}-${b.qfi}`}
                  empty={<EmptyState title="No QoS flows reported" />}
                />
              </section>
              <section>
                <CardHeader title="Provisioned rate caps" subtitle="The most the network allows per session (Session-AMBR)." />
                <DataTable
                  caption="Session rate caps"
                  columns={[
                    { id: "apn", header: "APN", num: true, wrap: true, cell: (a: AmbrEntry) => <span className="text-ink">{a.apn}</span> },
                    { id: "dl", header: "Down Mbps", num: true, align: "right", cell: (a) => a.dlMbps.toLocaleString() },
                    { id: "ul", header: "Up Mbps", num: true, align: "right", cell: (a) => a.ulMbps.toLocaleString() },
                  ]}
                  rows={phy.ambrCaps}
                  rowKey={(a) => a.apn}
                  empty={<EmptyState title="No rate caps reported" />}
                />
              </section>
            </Cols>
          )}

          {phy.ssbBeams.length > 0 && (
            <Card>
              <CardHeader title="SSB beams" subtitle="The tower's beams the modem can hear; it is served by the one tagged Serving." meta={`${phy.ssbBeams.length} tracked`} />
              <DataTable
                caption="SSB beams"
                columns={[
                  {
                    id: "beam",
                    header: "Beam",
                    cell: (b: SsbBeamEntry) => (
                      <span className="inline-flex items-center gap-2">
                        <span className="qm-fig qm-fig-cell text-ink">{b.beamId}</span>
                        {b.isServing && <Tag solid>Serving</Tag>}
                      </span>
                    ),
                  },
                  { id: "pci", header: "PCI", num: true, cell: (b) => b.pci },
                  { id: "rsrp", header: "RSRP dBm", cell: (b) => <RsrpCell value={b.rsrpDbm} />, width: "40%" },
                  { id: "rsrq", header: "RSRQ dB", num: true, align: "right", cell: (b) => fmtSigned(b.rsrqDb) },
                ]}
                rows={phy.ssbBeams.slice(0, 8)}
                rowKey={(b, i) => `${b.pci}-${b.beamId}-${i}`}
              />
            </Card>
          )}

          {dsp && (
            <Cols>
              <section>
                <CardHeader title="Modem thermal and transmit limits" subtitle="Read from the modem's own processor (QMI services over QRTR)." />
                <KVGrid flush>
                  <KV label="Thermal throttling" text>
                    <StateWord tone={dsp.anyThrottling ? "warn" : "good"}>{dsp.anyThrottling ? "Throttling" : "Not throttling"}</StateWord>
                  </KV>
                  <KV label="Transmit power backoff (SAR)" text>
                    <span className="inline-flex flex-wrap items-center justify-end gap-2">
                      {dsp.sarRfState != null && dsp.sarRfState > 0 ? <StateWord tone="warn">{dsp.sarLabel}</StateWord> : dsp.sarLabel}
                      {dsp.sarRfState != null && dsp.sarRfState > 0 && (
                        <Button size="sm" disabled={busy} onClick={() => void lockSarZero()}>
                          Remove backoff
                        </Button>
                      )}
                    </span>
                  </KV>
                  <KV label="Services answering">{dsp.dspServiceCount}</KV>
                  <KV label="Available" text>
                    {(Object.keys(DSP_CAPABILITY_LABEL) as Array<keyof DspCapabilities>)
                      .filter((k) => dsp.capabilities?.[k])
                      .map((k) => DSP_CAPABILITY_LABEL[k])
                      .join(", ") || "—"}
                  </KV>
                </KVGrid>
              </section>
              <section>
                <CardHeader title="Thermal mitigation devices" />
                <DataTable
                  caption="Thermal mitigation devices"
                  columns={[
                    { id: "name", header: "Device", num: true, cell: (d: TmdDeviceInfo) => <span className="text-ink">{d.name}</span> },
                    { id: "lvl", header: "Level", num: true, align: "right", cell: (d) => `${d.currentLevel} / ${d.maxLevel}` },
                    { id: "req", header: "Requested", num: true, align: "right", priority: 2, cell: (d) => d.requestedLevel },
                    {
                      id: "st",
                      header: "State",
                      cell: (d) => (d.throttling ? <StateWord tone="warn">Throttling</StateWord> : <span className="text-muted">Idle</span>),
                    },
                  ]}
                  rows={dsp.tmdDevices}
                  rowKey={(d) => d.name}
                  empty={<EmptyState title="No devices reported" />}
                />
              </section>
            </Cols>
          )}

          <Card>
            <CardHeader
              title="Tuning"
              subtitle="Modem switches for experts. Some take effect only after the modem reconnects or restarts."
              meta={dirty ? <span className="text-accent">{changeCount} edited</span> : "Matches the modem"}
            />
            <Callout tone="info" className="mt-3" title="Applied on trial">
              Every switch, the search order, band priorities, channel lists and the handover offset are applied on trial: the gateway reads each one back,
              and puts the previous values back by itself unless you keep the change. Not covered: the active SIM slot (applied on its own, at once) and the
              transmit power backoff override.
              <div className="mt-3">
                <Switch
                  label="Restart the radio to test it now"
                  description="Cycles the radio after applying (the link drops for a few seconds), so settings that only apply after a reconnect are in effect while you decide. The countdown starts once the link is back."
                  checked={radioCycle}
                  onChange={setRadioCycle}
                  disabled={busy}
                />
              </div>
            </Callout>

            {caSwitches.length > 0 && <h3 className="mt-4 border-b border-rule-strong pb-2 font-[550] text-ink">Aggregation and MIMO</h3>}
            {caSwitches.map(switchRow)}

            <h3 className="mt-6 border-b border-rule-strong pb-2 font-[550] text-ink">Latency, acquisition and SIM</h3>
            {latencySwitches.map(switchRow)}
            {draft.ratAcqOrder !== null && (
              <Field label="Search order" hint="Which network types the modem tries first when it attaches or recovers (rat_acq_order)." htmlFor="rt-rat" edited={edited("ratAcqOrder")}>
                <Select id="rt-rat" className="font-mono" value={draft.ratAcqOrder} onChange={(e) => setDraft({ ...draft, ratAcqOrder: e.target.value })}>
                  {ratOptions.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </Select>
              </Field>
            )}
            {draft.simSlot !== null && (
              <Field
                label="Active SIM slot"
                hint={
                  <>
                    Switching drops the connection and registers on the other SIM (AT+QUIMSLOT).
                    {draft.simDetEnabled != null ? ` SIM hot-swap detection is ${draft.simDetEnabled ? "on" : "off"}.` : ""}
                  </>
                }
                htmlFor="rt-sim"
                edited={edited("simSlot")}
              >
                <Select id="rt-sim" value={String(draft.simSlot)} onChange={(e) => setDraft({ ...draft, simSlot: Number(e.target.value) })}>
                  <option value="1">Slot 1 (primary)</option>
                  <option value="2">Slot 2 (secondary or eSIM)</option>
                </Select>
              </Field>
            )}

            <h3 className="mt-6 border-b border-rule-strong pb-2 font-[550] text-ink">Band priority and frequency steering</h3>
            <Field label="5G band priority" hint="Bands in order of preference, separated by colons. Empty clears the list." htmlFor="rt-nrprio" edited={saved != null && nrPrioText !== saved.nr5gBandPriority.join(":")}>
              <Input id="rt-nrprio" className="font-mono" placeholder="41:77:25:71" value={nrPrioText} onChange={(e) => setNrPrioText(e.target.value)} />
            </Field>
            <Field label="LTE band priority" hint="Bands in order of preference, separated by colons. Empty clears the list." htmlFor="rt-lteprio" edited={saved != null && ltePrioText !== saved.lteBandPriority.join(":")}>
              <Input id="rt-lteprio" className="font-mono" placeholder="66:2:41" value={ltePrioText} onChange={(e) => setLtePrioText(e.target.value)} />
            </Field>
            <Field
              label="Preferred 5G channels"
              hint="Up to 32 NR-ARFCN:SCS pairs the modem should try first, for example 501390:30. SCS may be left out."
              htmlFor="rt-pref"
              error={prefParsed.invalid.length > 0 ? `Not a channel: ${prefParsed.invalid.join(", ")}. Use digits, or ARFCN:SCS with SCS 15, 30, 60 or 120.` : undefined}
            >
              <Input
                id="rt-pref"
                className="font-mono"
                placeholder="501390:30, 521310:30"
                value={prefFreqText}
                onChange={(e) => setPrefFreqText(e.target.value)}
                aria-invalid={prefParsed.invalid.length > 0 || undefined}
                aria-describedby={prefParsed.invalid.length > 0 ? "rt-pref-error" : undefined}
              />
            </Field>
            <Field
              label="5G channel lock"
              hint="Attach the primary carrier only on these NR-ARFCN:SCS pairs; secondary carriers are still added. Empty unlocks."
              htmlFor="rt-lock"
              error={lockParsed.invalid.length > 0 ? `Not a channel: ${lockParsed.invalid.join(", ")}. Use digits, or ARFCN:SCS with SCS 15, 30, 60 or 120.` : undefined}
            >
              <Input
                id="rt-lock"
                className="font-mono"
                placeholder="501390:30"
                value={earfcnLockText}
                onChange={(e) => setEarfcnLockText(e.target.value)}
                aria-invalid={lockParsed.invalid.length > 0 || undefined}
                aria-describedby={lockParsed.invalid.length > 0 ? "rt-lock-error" : undefined}
              />
            </Field>
            {draft.eventA3Enabled !== null && (
              <Field
                label="Handover offset"
                hint="How much stronger a neighbour must be before the modem asks to move (Event A3, 0 to 255). Higher stops ping-pong between equal cells."
                edited={edited("eventA3Enabled") || (saved != null && a3OffsetText.trim() !== (saved.eventA3Offset != null ? String(saved.eventA3Offset) : ""))}
              >
                <div className="flex items-center gap-4">
                  <Switch checked={Boolean(draft.eventA3Enabled)} onChange={(next) => setDraft({ ...draft, eventA3Enabled: next })} ariaLabel="Handover offset" />
                  <Input type="number" min={0} max={255} className="!w-24 font-mono" value={a3OffsetText} onChange={(e) => setA3OffsetText(e.target.value)} aria-label="Handover offset value, 0 to 255" />
                </div>
              </Field>
            )}
          </Card>

          <RawSection />

          <SaveBar
            open={dirty}
            message={`${changeCount} unsaved ${changeCount === 1 ? "change" : "changes"}`}
            detail={
              hasInvalidArfcn
                ? "Fix the channel list marked above before applying."
                : mixedUncovered
                  ? "The SIM slot switch is not covered by keep-or-revert: apply it on its own, then the rest on trial."
                  : trialPending
                    ? "Another change is on trial: keep or revert it first."
                    : simSlotChanged
                      ? "Switching the SIM slot drops the connection and registers on the other SIM. Not covered by keep-or-revert."
                      : radioCycle
                        ? "Applied on trial with a radio restart; the countdown starts once the link is back."
                        : "Applied on trial; some switches only take effect at the next reconnect, possibly after the countdown."
            }
            onSave={handleApplyClick}
            onDiscard={resetDraft}
            saving={busy}
            disabled={hasInvalidArfcn || mixedUncovered || trialPending}
            saveLabel={simSlotChanged ? `Switch to SIM ${draft.simSlot}` : "Apply on trial"}
          />
        </>
      )}

      <ConfirmModal
        open={confirmSimSwitch}
        title={`Switch the active SIM to slot ${draft?.simSlot ?? ""}?`}
        body={
          <>
            <FailoverWarning action="Switching SIM slots" />
            <p>
              Changing the SIM slot (<code className="font-mono">AT+QUIMSLOT</code>) drops the cellular session and registers on the other SIM. Make sure a
              working SIM is in slot {draft?.simSlot}. This is not covered by keep-or-revert: nothing switches back by itself.
            </p>
          </>
        }
        confirmLabel={`Switch to SIM ${draft?.simSlot ?? ""}`}
        tone="primary"
        busy={busy}
        onClose={() => setConfirmSimSwitch(false)}
        onConfirm={() => {
          setConfirmSimSwitch(false);
          void executeApply(true);
        }}
      />
    </div>
  );
}
