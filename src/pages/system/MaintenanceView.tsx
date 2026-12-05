import { Button, Card, CardHeader, Chip, Field, Input, Skeleton, StateWord, Switch } from "../../components/ui";
import type { SystemController } from "./useSystemController";
import { FailoverCard, NotificationsCard } from "./NotificationsView";
import { LoadError, SecretInput, StackField } from "../admin/shared";

const WEEK = [
  { id: "monday", short: "Mon" },
  { id: "tuesday", short: "Tue" },
  { id: "wednesday", short: "Wed" },
  { id: "thursday", short: "Thu" },
  { id: "friday", short: "Fri" },
  { id: "saturday", short: "Sat" },
  { id: "sunday", short: "Sun" },
];

export function MaintenanceView({ ctl }: { ctl: SystemController }) {
  const data = ctl.maintQuery.data;
  const loading = ctl.maintQuery.isLoading;
  const enabled = Boolean(data?.scheduledReboot?.enabled);
  const days = ctl.rebDays.map((d) => d.toLowerCase());
  const dayText = days.length === 7 ? "every day" : WEEK.filter((d) => days.includes(d.id)).map((d) => d.short).join(", ") || "no days";
  const smtpOk = Boolean(data?.alerts?.smtpConfigured);
  const saving = ctl.busy === "reb";

  const toggleDay = (dayId: string) => {
    ctl.setRebDays((prev) => {
      const lower = prev.map((d) => d.toLowerCase());
      if (lower.includes(dayId)) {
        const next = lower.filter((d) => d !== dayId);
        // Keep at least one day selected so the schedule stays valid.
        return next.length > 0 ? next : lower;
      }
      return WEEK.map((w) => w.id).filter((id) => id === dayId || lower.includes(id));
    });
  };

  const emailAccount = (
    <form onSubmit={ctl.saveSmtp} className="space-y-3">
      <p className="text-xs">
        {smtpOk ? (
          <StateWord tone="good">
            <span className="font-normal text-ink-2">
              {data?.alerts?.recipient ? (
                <>
                  Account saved. Messages go to <span className="qm-fig break-all text-ink">{data.alerts.recipient}</span>
                </>
              ) : (
                "Account saved. No recipient is set."
              )}
            </span>
          </StateWord>
        ) : (
          <span className="text-muted">Email needs an account to send from. Add one here, then turn the channel on.</span>
        )}
      </p>
      <div className="grid gap-3 sm:grid-cols-2">
        <StackField label="Send from" htmlFor="qm-smtp-sender" hint="A Gmail address.">
          <Input id="qm-smtp-sender" type="email" inputMode="email" autoComplete="off" value={ctl.smtpSender} onChange={(e) => ctl.setSmtpSender(e.target.value)} placeholder="sender@gmail.com" />
        </StackField>
        <StackField label="App password" htmlFor="qm-smtp-pw" hint="Made under Google Account, Security. Not your normal password.">
          <SecretInput id="qm-smtp-pw" autoComplete="new-password" value={ctl.smtpPassword} onChange={(e) => ctl.setSmtpPassword(e.target.value)} placeholder={smtpOk ? "Saved; type to replace" : ""} />
        </StackField>
      </div>
      <StackField label="Send to" htmlFor="qm-smtp-to">
        <Input id="qm-smtp-to" type="email" inputMode="email" value={ctl.smtpRecipient} onChange={(e) => ctl.setSmtpRecipient(e.target.value)} placeholder="alerts@example.com" />
      </StackField>
      <Button type="submit" size="sm" loading={ctl.busy === "smtp-save"}>
        {ctl.busy === "smtp-save" ? "Saving…" : "Save email account"}
      </Button>
    </form>
  );

  return (
    <>
      <Card className="!pt-0">
        <CardHeader title="Scheduled restart" meta={loading || !data ? undefined : enabled ? `Restarts ${dayText} at ${ctl.rebTime}` : "Off"} />
        {ctl.maintQuery.isError && !data ? (
          <LoadError title="Couldn't load the restart schedule" error={ctl.maintQuery.error} onRetry={() => void ctl.maintQuery.refetch()} />
        ) : loading ? (
          <Skeleton className="h-40" />
        ) : (
          <div className="border-t border-rule">
            <Field
              label="Restart the gateway on a schedule"
              hint="A weekly restart clears slow leaks in the modem firmware. The connection drops for one to two minutes. While the gateway carries failover traffic the restart waits."
            >
              <div className="flex items-center gap-3">
                <Switch checked={enabled} onChange={ctl.saveScheduledReboot} disabled={saving} ariaLabel="Restart the gateway on a schedule" />
                <span className="text-xs text-muted">{enabled ? "On" : "Off"}</span>
              </div>
            </Field>
            <Field label="Days" hint="At least one day stays selected.">
              <div className="flex flex-wrap gap-2" role="group" aria-label={`Restart days: ${dayText}`}>
                {WEEK.map((d) => (
                  <Chip key={d.id} checked={days.includes(d.id)} disabled={saving} onChange={() => toggleDay(d.id)}>
                    {d.short}
                  </Chip>
                ))}
              </div>
            </Field>
            <Field label="Time" htmlFor="qm-reb-time" hint="Gateway local time, 24-hour.">
              <div className="flex flex-wrap items-center gap-2">
                <Input id="qm-reb-time" type="time" value={ctl.rebTime} onChange={(e) => ctl.setRebTime(e.target.value)} className="!w-32 font-mono" />
                {ctl.rebDirty && (
                  <Button variant="primary" onClick={() => ctl.saveScheduledReboot(enabled)} loading={saving}>
                    Save schedule
                  </Button>
                )}
              </div>
            </Field>
          </div>
        )}
      </Card>

      <NotificationsCard smtpConfigured={smtpOk} emailAccount={emailAccount} />
      <FailoverCard />
    </>
  );
}
