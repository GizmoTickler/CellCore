import { ShieldAlert } from "lucide-react";
import { MetricTile, ScrollTableWrap, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { KV, KVGrid } from "@/components/ui";
import { fmtSigned, formatBitrate, formatDuration, formatPercent, NO_DATA } from "@/lib/format";
import { useWsStore } from "@/stores/ws-store";
import type { CsiMetrics, McsDetail, PhyDiagnostics, RadioTuningState } from "@/types/cellcore";
import { Fold } from "./radio-ui";

export interface DspResp {
  dsp?: {
    anyThrottling?: boolean;
    sarRfState?: number | null;
    sarLabel?: string;
    tmdDevices?: Array<{ name: string; currentLevel?: number; maxLevel?: number; throttling?: boolean }>;
  };
}

const csi = (c: CsiMetrics | null | undefined) => (c ? `CQI ${c.cqi} · rank ${c.ri} · MCS ${c.mcs} · PMI ${c.pmi}` : NO_DATA);
const mcs = (m: McsDetail | null | undefined) => (m ? `${m.mcs} · ${m.modulation}` : NO_DATA);
const dbm = (v: number | null | undefined, unit = "dBm") => (v == null ? NO_DATA : `${fmtSigned(v)} ${unit}`);
const yesNo = (v: boolean | null | undefined) => (v == null ? NO_DATA : v ? "Yes" : "No");

function residency(r: PhyDiagnostics["rrcResidency"], key: "connected" | "idle" | "inactive"): string {
  if (!r) return NO_DATA;
  const total = r.connected + r.idle + r.inactive;
  return `${formatDuration(r[key])}${total > 0 ? ` (${formatPercent((r[key] / total) * 100)})` : ""}`;
}

/** Everything GET /cellular/tuning and /cellular/dsp report about the live radio. */
export function PhyStatusPanel({ phy, tuning, dsp }: { phy: PhyDiagnostics | undefined; tuning: RadioTuningState | undefined; dsp: DspResp | undefined }) {
  const thermals = useWsStore((s) => s.modem?.thermals ?? null);
  const sec = phy?.airSecurity;
  const nullCipher = Boolean(sec && (sec.nullCipherAlert || /^(NEA0|EEA0|GEA0)$/i.test(sec.cipherName)));
  const d = dsp?.dsp;
  const devices = d?.tmdDevices ?? [];
  const tx = phy?.nr5gTxPwrDetail;
  const beams = phy?.ssbBeams ?? [];
  const bearers = phy?.qosBearers ?? [];
  const caps = phy?.ambrCaps ?? [];

  return (
    <div className="space-y-3">
      {nullCipher && (
        <div role="alert" className="flex items-start gap-2.5 rounded-xl border border-bad bg-bad-soft p-3 text-xs text-bad-ink">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          <div>
            <div className="font-semibold text-ink">No encryption on the air ({sec?.cipherName})</div>
            <p className="mt-0.5">
              {sec?.unregistered ? "The modem is not registered. " : ""}This can be a rogue cell. Check the serving PCI and channel now.
            </p>
          </div>
        </div>
      )}
      {phy?.mimoRankDropWarning && (
        <div role="status" className="rounded-xl border border-warn/40 bg-warn-soft p-3 text-xs text-warn-ink">
          {phy.mimoRankDropWarning}
        </div>
      )}

      <div className="grid grid-cols-2 gap-2">
        <MetricTile label="Air cipher" value={sec?.cipherName ?? NO_DATA} hint={sec?.integrityName ? `Integrity ${sec.integrityName}` : undefined} tone={!sec ? "neutral" : nullCipher ? "bad" : "good"} mono />
        <MetricTile label="Connection" value={phy?.rrcState?.stateName ?? NO_DATA} hint={phy?.rrcState?.rat} mono />
        <MetricTile label="5G signal report" value={phy?.nr5gCsi ? `CQI ${phy.nr5gCsi.cqi}` : NO_DATA} hint={phy?.nr5gCsi ? `Rank ${phy.nr5gCsi.ri} · MCS ${phy.nr5gCsi.mcs}` : undefined} mono />
        <MetricTile label="Heat and SAR" value={d?.anyThrottling == null ? NO_DATA : d.anyThrottling ? "Throttled" : "Normal"} hint={d?.sarLabel ?? (d?.sarRfState != null ? `SAR state ${d.sarRfState}` : undefined)} tone={d?.anyThrottling == null ? "neutral" : d.anyThrottling ? "warn" : "good"} />
      </div>

      <Fold title="Link details">
        <KVGrid className="[&_dd]:text-right">
          <KV label="5G channel state">{csi(phy?.nr5gCsi)}</KV>
          <KV label="LTE channel state">{csi(phy?.lteCsi)}</KV>
          <KV label="5G MIMO layers">{phy?.nr5gMimoLayers ?? NO_DATA}</KV>
          <KV label="5G active rank">{phy?.nr5gActiveRank ?? NO_DATA}</KV>
          <KV label="5G download MCS">{mcs(phy?.nr5gDlMcs)}</KV>
          <KV label="5G upload MCS">{mcs(phy?.nr5gUlMcs)}</KV>
          <KV label="5G download block errors">{formatPercent(phy?.nr5gDlBler, 2)}</KV>
          <KV label="5G upload block errors">{formatPercent(phy?.nr5gUlBler, 2)}</KV>
          <KV label="LTE download block errors">{formatPercent(phy?.lteDlBler, 2)}</KV>
          <KV label="5G path loss">{dbm(phy?.nr5gPathlossDb, "dB")}</KV>
        </KVGrid>
      </Fold>
      <Fold title="Transmit power" note={tx ? `${fmtSigned(tx.headroomDb)} dB headroom` : NO_DATA}>
        <KVGrid className="[&_dd]:text-right">
          <KV label="Data channel (PUSCH)">{dbm(tx?.puschDbm)}</KV>
          <KV label="Control channel (PUCCH)">{dbm(tx?.pucchDbm)}</KV>
          <KV label="Sounding (SRS)">{dbm(tx?.srsDbm)}</KV>
          <KV label="Maximum allowed">{dbm(tx?.maxDbm)}</KV>
          <KV label="Headroom">{dbm(tx?.headroomDb, "dB")}</KV>
        </KVGrid>
      </Fold>
      <Fold title="Connection and device">
        <KVGrid className="[&_dd]:text-right">
          <KV label="Time connected">{residency(phy?.rrcResidency, "connected")}</KV>
          <KV label="Time idle">{residency(phy?.rrcResidency, "idle")}</KV>
          <KV label="Time inactive">{residency(phy?.rrcResidency, "inactive")}</KV>
          <KV label="C-RNTI">{phy?.cRnti != null ? `0x${phy.cRnti.toString(16).toUpperCase().padStart(4, "0")}` : NO_DATA}</KV>
          <KV label="Overheating reported" text>{yesNo(phy?.overheatInd)}</KV>
          <KV label="Fast path offload (SFE)" text>{yesNo(phy?.sfeEnabled)}</KV>
          <KV label="SIM card detection" text>{yesNo(tuning?.simDetEnabled)}</KV>
          <KV label="SIM slot">{tuning?.simSlot ?? NO_DATA}</KV>
        </KVGrid>
      </Fold>
      <Fold title="Beams" note={phy ? beams.length : NO_DATA}>
        {beams.length === 0 ? (
          <p className="text-muted">The modem reports no beams.</p>
        ) : (
          <ScrollTableWrap label="5G beams">
            <table className="w-full text-left">
              <thead>
                <tr className="border-b border-rule text-muted">
                  {["PCI", "Beam", "RSRP", "RSRQ"].map((h) => (
                    <th key={h} className="px-2.5 py-1.5 font-semibold">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-rule font-mono text-ink">
                {beams.map((b, i) => (
                  <tr key={`${b.pci}-${b.beamId}-${i}`}>
                    <td className="px-2.5 py-1.5">{b.pci}</td>
                    <td className="px-2.5 py-1.5">
                      {b.beamId} {b.isServing && <StatusPill tone="good">Serving</StatusPill>}
                    </td>
                    <td className="px-2.5 py-1.5">{dbm(b.rsrpDbm)}</td>
                    <td className="px-2.5 py-1.5">{dbm(b.rsrqDb, "dB")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollTableWrap>
        )}
      </Fold>
      <Fold title="Bearers and carrier speed caps" note={phy ? bearers.length : NO_DATA}>
        {bearers.length === 0 && <p className="text-muted">The modem reports no 5G bearers.</p>}
        {bearers.map((b) => (
          <div key={`${b.cid}-${b.qfi}`}>
            <div className="break-all font-mono text-ink">{b.apn || NO_DATA}</div>
            <div className="text-muted">
              5QI {b.fiveQi} · {b.priorityLabel} · CID {b.cid} · QFI {b.qfi}
            </div>
          </div>
        ))}
        {caps.length > 0 && (
          <KVGrid className="border-t border-rule pt-3">
            {caps.map((a, i) => (
              <KV key={`${a.apn}-${i}`} label={`${a.apn || "Session"} cap`}>
                {`↓ ${a.dlUnlimited ? "No limit" : formatBitrate(a.dlMbps * 1e6)} · ↑ ${a.ulUnlimited ? "No limit" : formatBitrate(a.ulMbps * 1e6)}`}
              </KV>
            ))}
          </KVGrid>
        )}
      </Fold>
      <Fold title="Temperature limits" note={thermals?.length ? `${Math.max(...thermals.map((t) => t.celsius)).toFixed(0)} °C max` : NO_DATA}>
        {devices.length === 0 && !thermals?.length && <p className="text-muted">No thermal readings.</p>}
        <div className="flex flex-wrap gap-1.5">
          {devices.map((x) => (
            <StatusPill key={x.name} tone={x.throttling || (x.currentLevel ?? 0) > 0 ? "warn" : "neutral"} mono>
              {x.name}: {x.currentLevel ?? NO_DATA}/{x.maxLevel ?? NO_DATA}
            </StatusPill>
          ))}
          {(thermals ?? []).map((t) => (
            <StatusPill key={t.sensor} tone={t.celsius >= 75 ? "warn" : "neutral"} mono>
              {t.sensor}: {t.celsius.toFixed(0)} °C
            </StatusPill>
          ))}
        </div>
      </Fold>
    </div>
  );
}
