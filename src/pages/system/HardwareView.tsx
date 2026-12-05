import { useMemo } from "react";
import { Eye, EyeOff, Pencil } from "lucide-react";
import { useWsStore } from "../../stores/ws-store";
import type { TempSensor } from "../../types/cellcore";
import { Button, Callout, Cols, CopyButton, EmptyState, Fact, Facts, Input, KV, KVGrid, Meter, Modal, StateWord, Switch } from "../../components/ui";
import { FailoverWarning } from "../../components/obs";
import { DialogFooter, Mono, StackField } from "../admin/shared";
import { classifyThermalSubsystem, validateImeiLuhn, type SystemController, type ThermalSubsystem } from "./useSystemController";
import { HEAT_HOT, HEAT_WARM, heatPct, heatTone, heatVerdict, heatWord } from "./parts";

const EMPTY_THERMALS: TempSensor[] = [];

/** Plain names for the modem's sensor groups; the raw sensor names stay as the modem reports them. */
const GROUP_LABEL: Record<ThermalSubsystem, string> = {
  "CPU Cluster": "Processor",
  "Baseband & DSP": "Modem and memory",
  "RF Transceiver": "Radio and amplifiers",
  "PHY & Chassis": "Board and case",
};

export function HardwareView({ ctl }: { ctl: SystemController }) {
  return (
    <>
      <Cols first>
        <Identity ctl={ctl} />
        <TemperatureSummary ctl={ctl} />
      </Cols>
      <Sensors ctl={ctl} />
      <ImeiModal ctl={ctl} />
    </>
  );
}

/* ───────────────────────── Identity ───────────────────────── */

function Identity({ ctl }: { ctl: SystemController }) {
  const id = useWsStore((s) => s.modem?.identity);
  const { revealSecrets, secretsData } = ctl;
  const shown = (full: string | undefined, masked: string | undefined) => (revealSecrets && full ? full : masked || "—");
  const copy = (full: string | undefined) => (revealSecrets && full ? <CopyButton value={full} /> : null);

  return (
    <section aria-labelledby="qm-dev-id">
      <div className="qm-sec-h flex-wrap">
        <h2 id="qm-dev-id" className="qm-eyebrow">
          Identity
        </h2>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <Button size="sm" onClick={ctl.handleToggleReveal} loading={ctl.busy === "secrets"} aria-pressed={revealSecrets}>
            {ctl.busy !== "secrets" && (revealSecrets ? <EyeOff className="h-3.5 w-3.5" aria-hidden /> : <Eye className="h-3.5 w-3.5" aria-hidden />)}
            {revealSecrets ? "Hide numbers" : "Show full numbers"}
          </Button>
          <Button size="sm" variant="ghost" onClick={ctl.openImeiModal}>
            <Pencil className="h-3.5 w-3.5" aria-hidden />
            Change IMEI
          </Button>
        </div>
      </div>
      <KVGrid flush>
        <KV label="Model" text>
          {id?.model || "—"}
        </KV>
        <KV label="Maker" text>
          {id?.manufacturer || <span className="font-normal text-muted">Not reported</span>}
        </KV>
        <KV label="Chipset" text>
          Qualcomm SDX75{id?.rel ? ` · 3GPP ${id.rel}` : ""}
        </KV>
        <KV label="Firmware">
          <span className="inline-flex items-center gap-1">
            {id?.revision || "—"}
            {id?.revision && <CopyButton value={id.revision} />}
          </span>
        </KV>
        <KV label="IMEI · device number">
          <span className="inline-flex items-center gap-1">
            {shown(secretsData?.imei, id?.maskedImei)}
            {copy(secretsData?.imei)}
          </span>
        </KV>
        <KV label="ICCID · SIM card number">
          <span className="inline-flex items-center gap-1">
            {shown(secretsData?.iccid, id?.maskedIccid)}
            {copy(secretsData?.iccid)}
          </span>
        </KV>
        <KV label="IMSI · subscriber number">
          <span className="inline-flex items-center gap-1">
            {shown(secretsData?.imsi, id?.maskedImsi)}
            {copy(secretsData?.imsi)}
          </span>
        </KV>
        <KV label="SIM slot">{id?.simSlot ?? 1}</KV>
      </KVGrid>
      <p className="mt-3 max-w-prose text-xs text-muted">
        {revealSecrets ? "The numbers are shown in full. Hide them again before you share your screen." : "The device and SIM numbers are partly hidden. Showing them reads them from the modem."}
        {id?.hasPreviousImei ? " An earlier IMEI is kept as a backup." : ""}
      </p>
    </section>
  );
}

/* ───────────────────────── Temperature ───────────────────────── */

function useThermals() {
  const all = useWsStore((s) => s.modem?.thermals) ?? EMPTY_THERMALS;
  const stats = useMemo(() => {
    if (all.length === 0) return null;
    let hottest = all[0];
    let coolest = all[0];
    let sum = 0;
    for (const t of all) {
      if (t.celsius > hottest.celsius) hottest = t;
      if (t.celsius < coolest.celsius) coolest = t;
      sum += t.celsius;
    }
    return { hottest, coolest, avg: Math.round((sum / all.length) * 10) / 10 };
  }, [all]);
  return { all, stats };
}

/** A temperature as figure and unit in the operator's unit. */
function tempParts(celsius: number, fahrenheit: boolean, delta = false): { value: string; unit: string } {
  if (fahrenheit) return { value: String(Math.round(delta ? (celsius * 9) / 5 : (celsius * 9) / 5 + 32)), unit: "°F" };
  return { value: String(Math.round(celsius * 10) / 10), unit: "°C" };
}

function Temp({ celsius, fahrenheit, delta }: { celsius: number; fahrenheit: boolean; delta?: boolean }) {
  const p = tempParts(celsius, fahrenheit, delta);
  return (
    <>
      <span className="qm-fig">{p.value}</span>
      <small>{p.unit}</small>
    </>
  );
}

function TemperatureSummary({ ctl }: { ctl: SystemController }) {
  const { all, stats } = useThermals();
  const f = ctl.useFahrenheit;
  const verdict = heatVerdict(stats?.hottest.celsius ?? null);
  const hot = stats ? tempParts(stats.hottest.celsius, f) : null;
  return (
    <section aria-labelledby="qm-dev-temp">
      <div className="qm-sec-h">
        <h2 id="qm-dev-temp" className="qm-eyebrow">
          Temperature
        </h2>
        <div className="qm-meta">{all.length > 0 ? `${all.length} sensors` : ""}</div>
      </div>
      {stats && hot ? (
        <>
          <div className="flex items-end justify-between gap-4">
            <div>
              <div className="text-xs text-muted">Hottest sensor</div>
              <div className="mt-1 flex items-baseline">
                <span className="qm-fig qm-fig-xl text-ink">{hot.value}</span>
                <span className="qm-unit">{hot.unit}</span>
              </div>
            </div>
            <div className="pb-1 text-right">
              <StateWord tone={verdict.tone}>{verdict.label}</StateWord>
              <div className="qm-fig mt-0.5 text-xs text-muted">{stats.hottest.sensor}</div>
            </div>
          </div>
          <Meter className="mt-4" pct={heatPct(stats.hottest.celsius)} tone={verdict.tone} label={`Hottest sensor, ${hot.value} ${hot.unit}`} />
          <p className="mt-2 text-xs text-muted">{verdict.note}</p>
          <Facts className="mt-4 max-sm:!grid-cols-3 max-sm:[&>div]:!border-b-0 max-sm:[&>div]:!pb-0">
            <Fact label="Average">
              <Temp celsius={stats.avg} fahrenheit={f} />
            </Fact>
            <Fact label="Coolest">
              <Temp celsius={stats.coolest.celsius} fahrenheit={f} />
            </Fact>
            <Fact label="Room before hot">
              <Temp celsius={Math.max(0, HEAT_HOT - stats.hottest.celsius)} fahrenheit={f} delta />
            </Fact>
          </Facts>
        </>
      ) : (
        <EmptyState title="No temperature readings yet" hint="The modem has not reported its sensors. They appear here a few seconds after it connects." />
      )}
    </section>
  );
}

function Sensors({ ctl }: { ctl: SystemController }) {
  const { all } = useThermals();
  const f = ctl.useFahrenheit;
  const groups = useMemo(() => {
    const g: Record<ThermalSubsystem, TempSensor[]> = { "CPU Cluster": [], "Baseband & DSP": [], "RF Transceiver": [], "PHY & Chassis": [] };
    for (const t of all) g[classifyThermalSubsystem(t.sensor)].push(t);
    return (Object.entries(g) as Array<[ThermalSubsystem, TempSensor[]]>).filter(([, s]) => s.length > 0);
  }, [all]);
  if (groups.length === 0) return null;
  const warm = tempParts(HEAT_WARM, f);
  const hot = tempParts(HEAT_HOT, f);
  return (
    <section aria-labelledby="qm-dev-sensors" className="qm-section">
      <div className="qm-sec-h">
        <h2 id="qm-dev-sensors" className="qm-eyebrow">
          Sensors
        </h2>
        <div className="qm-meta">
          Warm from {warm.value} {warm.unit} · hot from {hot.value} {hot.unit}
        </div>
      </div>
      <div className="grid gap-x-16 gap-y-6 lg:grid-cols-2">
        {groups.map(([name, sensors]) => (
          <div key={name} className="min-w-0">
            <h3 className="border-b border-rule-strong pb-2 font-semibold text-ink">{GROUP_LABEL[name]}</h3>
            <ul>
              {sensors.map((s) => {
                const p = tempParts(s.celsius, f);
                const tone = heatTone(s.celsius);
                return (
                  <li key={s.sensor} className="grid min-h-9 grid-cols-[minmax(0,7.5rem)_minmax(0,1fr)_3.5rem_4.25rem] items-center gap-3 border-b border-rule last:border-b-0">
                    <span className="qm-fig truncate text-xs text-ink-2" title={s.sensor}>
                      {s.sensor}
                    </span>
                    <Meter pct={heatPct(s.celsius)} tone={tone} thin />
                    <span className="qm-fig qm-fig-cell text-right text-ink">
                      {p.value}
                      <span className="qm-unit">{p.unit}</span>
                    </span>
                    <StateWord tone={tone} className="text-xs">
                      {heatWord(s.celsius)}
                    </StateWord>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </div>
    </section>
  );
}

/* ───────────────────────── IMEI edit (password-confirmed) ───────────────────────── */

function ImeiModal({ ctl }: { ctl: SystemController }) {
  const luhnOk = validateImeiLuhn(ctl.newImeiInput);
  const typed = ctl.newImeiInput.trim().length > 0;
  return (
    <Modal open={ctl.imeiModalOpen} onClose={ctl.closeImeiModal} title="Change the IMEI">
      <form onSubmit={ctl.handleSubmitImei} className="space-y-4">
        <Callout tone="warn" title="This rewrites the modem's device number">
          A carrier can refuse a device whose IMEI it does not expect. The current IMEI is saved first (<Mono>cellcore.imei.previous</Mono>) so it can be put back.
        </Callout>

        <StackField
          label="New IMEI"
          htmlFor="qm-imei-new"
          hint={!typed ? "15 digits." : luhnOk ? "15 digits, check digit correct." : undefined}
          error={typed && !luhnOk ? "Enter 15 digits with a correct check digit." : undefined}
        >
          <div className="flex gap-2">
            <Input
              id="qm-imei-new"
              value={ctl.newImeiInput}
              onChange={(e) => ctl.setNewImeiInput(e.target.value)}
              className="font-mono"
              inputMode="numeric"
              maxLength={15}
              aria-invalid={typed && !luhnOk}
              autoComplete="off"
              required
            />
            {ctl.secretsData?.previousImei && (
              <Button className="shrink-0" onClick={() => ctl.setNewImeiInput(ctl.secretsData?.previousImei || "")}>
                Use the saved one
              </Button>
            )}
          </div>
        </StackField>

        <StackField label="Gateway password" htmlFor="qm-imei-pw" hint="The password you sign in with. It is asked again because this change is hard to undo.">
          <Input id="qm-imei-pw" type="password" value={ctl.imeiPasswordInput} onChange={(e) => ctl.setImeiPasswordInput(e.target.value)} autoComplete="current-password" required />
        </StackField>

        <div className="border-t border-rule pt-4">
          <Switch
            label="Restart the radio now"
            description="The new IMEI takes effect after the radio restarts. The connection drops for about 10 seconds."
            checked={ctl.imeiApplyNow}
            onChange={ctl.setImeiApplyNow}
          />
        </div>

        {ctl.imeiApplyNow && <FailoverWarning action="Writing the IMEI and restarting the radio" />}

        <DialogFooter>
          <Button onClick={ctl.closeImeiModal}>Cancel</Button>
          <Button type="submit" variant="danger" disabled={!luhnOk || !ctl.imeiPasswordInput} loading={ctl.busy === "imei-save"}>
            {ctl.busy === "imei-save" ? "Writing…" : "Write the IMEI"}
          </Button>
        </DialogFooter>
      </form>
    </Modal>
  );
}
