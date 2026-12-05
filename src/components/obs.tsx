import React from "react";
import {
  Activity,
  AlertTriangle,
  ArrowLeftRight,
  Clock,
  Download,
  Droplets,
  Gauge,
  Globe,
  Layers,
  LifeBuoy,
  MessageSquare,
  Network,
  Play,
  Power,
  Radio,
  Router,
  ShieldAlert,
  ShieldCheck,
  Shield,
  Undo2,
  Wifi,
  WifiOff,
} from "lucide-react";
import { cn, formatBitrate, formatBytes, formatClock, formatDateTime, formatDuration, formatWhen } from "../lib/utils";
import { useObsStore } from "../stores/obs-store";
import type { EventSeverity, EventType, ObsEvent } from "../types/obs";
import { Badge, Button, Callout, Modal, type BadgeVariant } from "./ui";

/* ───────────────────────── Event vocabulary ───────────────────────── */

export type EventGroup = "radio" | "link" | "recovery" | "failover" | "usage" | "system";

export const EVENT_META: Record<EventType, { label: string; group: EventGroup; icon: React.ComponentType<{ className?: string }> }> = {
  handover: { label: "Handover", group: "radio", icon: ArrowLeftRight },
  band_change: { label: "Band change", group: "radio", icon: Radio },
  rat_change: { label: "RAT change", group: "radio", icon: Radio },
  ca_change: { label: "Carrier aggregation", group: "radio", icon: Layers },
  registration_lost: { label: "Registration lost", group: "link", icon: WifiOff },
  registration_regained: { label: "Registration regained", group: "link", icon: Wifi },
  bearer_change: { label: "Data bearer", group: "link", icon: Network },
  public_ip_change: { label: "Public IP", group: "link", icon: Globe },
  quecwatch_recovery: { label: "LinkWatch recovery", group: "recovery", icon: LifeBuoy },
  r10_action: { label: "Router recovery (IPC)", group: "recovery", icon: Router },
  scheduled_reboot: { label: "Scheduled reboot", group: "system", icon: Power },
  daemon_start: { label: "Daemon start", group: "system", icon: Play },
  ota_install: { label: "Update installed", group: "system", icon: Download },
  failover_start: { label: "Failover started", group: "failover", icon: ShieldAlert },
  failover_end: { label: "Failover ended", group: "failover", icon: ShieldCheck },
  work_deferred: { label: "Work deferred", group: "failover", icon: Clock },
  forced_action: { label: "Forced action", group: "failover", icon: AlertTriangle },
  usage_threshold: { label: "Usage threshold", group: "usage", icon: Gauge },
  standby_leak: { label: "Standby leak", group: "usage", icon: Droplets },
  sms_received: { label: "SMS received", group: "system", icon: MessageSquare },
  vpn: { label: "VPN", group: "link", icon: Shield },
  antenna_degraded: { label: "Antenna degraded", group: "radio", icon: AlertTriangle },
  thermal_throttle: { label: "Thermal throttle", group: "system", icon: Gauge },
  sar_backoff: { label: "SAR backoff", group: "radio", icon: Radio },
  air_cipher_null: { label: "Null air cipher", group: "link", icon: ShieldAlert },
  modem_ssr: { label: "Modem SSR", group: "recovery", icon: LifeBuoy },
  cell_lock_bypassed: { label: "Cell lock deadman", group: "recovery", icon: LifeBuoy },
  login_throttled: { label: "Login throttled", group: "system", icon: ShieldAlert },
  radio_reverted: { label: "Radio change reverted", group: "radio", icon: Undo2 },
  safe_mode: { label: "Safe mode", group: "system", icon: LifeBuoy },
};

export const EVENT_GROUPS: Array<{ id: EventGroup; label: string }> = [
  { id: "radio", label: "Radio" },
  { id: "link", label: "Link" },
  { id: "recovery", label: "Recovery" },
  { id: "failover", label: "Failover" },
  { id: "usage", label: "Usage" },
  { id: "system", label: "System" },
];

export function eventLabel(t: string): string {
  return EVENT_META[t as EventType]?.label ?? t.replace(/_/g, " ");
}

/** Good news reads as good, not as neutral info. */
const POSITIVE: EventType[] = ["registration_regained", "failover_end"];

export function eventTone(e: Pick<ObsEvent, "type" | "severity">): { badge: BadgeVariant; dot: string; text: string } {
  if (e.severity === "critical") return { badge: "danger", dot: "bg-bad", text: "text-bad-ink" };
  if (e.severity === "warning") return { badge: "warning", dot: "bg-warn", text: "text-warn-ink" };
  if (POSITIVE.includes(e.type)) return { badge: "success", dot: "bg-good", text: "text-good-ink" };
  return { badge: "neutral", dot: "bg-rule-strong", text: "text-ink-2" };
}

export function severityLabel(s: EventSeverity): string {
  return s === "critical" ? "Critical" : s === "warning" ? "Warning" : "Info";
}

/** One event line: icon, title, meta. */
export function EventRow({ event, showDate = false }: { event: ObsEvent; showDate?: boolean }) {
  const meta = EVENT_META[event.type];
  const Icon = meta?.icon ?? Activity;
  const tone = eventTone(event);
  return (
    <div className="flex min-w-0 items-start gap-3 border-b border-rule py-2 last:border-0">
      <time className={cn("qm-fig qm-fig-cell shrink-0 text-muted", showDate ? "w-[88px]" : "w-11")} dateTime={new Date(event.ts * 1000).toISOString()}>
        {showDate ? formatDateTime(event.ts) : formatClock(event.ts)}
      </time>
      <Icon className={cn("mt-[3px] h-3.5 w-3.5 shrink-0", tone.text)} aria-hidden />
      {/* The title, then what kind of event it was and how long ago. Stacked below 1024 px, where
          the title wraps; side by side from 1024 px, where it is cut with an ellipsis (whole in the
          tooltip). */}
      <div className="min-w-0 flex-1 lg:flex lg:items-baseline lg:gap-2">
        <div className="font-[550] text-ink [overflow-wrap:anywhere] lg:truncate" title={event.title}>
          {event.title}
        </div>
        <div className="shrink-0 whitespace-nowrap text-xs text-muted">
          {eventLabel(event.type)}
          {showDate ? "" : ` · ${formatWhen(event.ts)}`}
        </div>
      </div>
      {event.severity !== "info" && (
        <Badge variant={tone.badge} className="mt-0.5 shrink-0">
          {severityLabel(event.severity)}
        </Badge>
      )}
    </div>
  );
}

/* ───────────────────────── Failover state ───────────────────────── */

export function useFailoverActive(): boolean {
  return useObsStore((s) => Boolean(s.failover?.active));
}

/** Small badge for the shell and the Now hero; renders nothing in standby. */
export function FailoverBadge({ compact = false, className }: { compact?: boolean; className?: string }) {
  const f = useObsStore((s) => s.failover);
  if (!f?.active) return null;
  const why = f.source === "hint" ? "Upstream router reported this link as active" : "Sustained traffic above the baseline";
  return (
    <span title={`Carrying failover traffic. ${why}.`} className={cn("inline-flex", className)}>
      <Badge variant="warning" dot>
        {compact ? "Failover" : "Carrying failover traffic"}
      </Badge>
    </span>
  );
}

/** Inline callout for confirm dialogs of disruptive actions. */
export function FailoverWarning({ action }: { action?: string }) {
  const f = useObsStore((s) => s.failover);
  if (!f?.active) return null;
  const since = f.episode ? formatDuration(Date.now() / 1000 - f.episode.startedAt) : null;
  return (
    <Callout tone="bad" role="alert" title="This modem is carrying failover traffic">
      The primary link is down and production traffic runs over cellular{since ? ` (for ${since}` : ""}
      {since ? `, ${formatBytes(f.episode?.bytes ?? 0, 1)} so far)` : ""}. {action ? `${action} will` : "This will"} interrupt it.
    </Callout>
  );
}

/** Global confirm dialog used by `disruptiveFetch` when no page dialog was shown. */
export function FailoverConfirmHost() {
  const pending = useObsStore((s) => s.pendingConfirm);
  const resolve = useObsStore((s) => s.resolveConfirm);
  const f = useObsStore((s) => s.failover);
  return (
    <Modal open={pending != null} onClose={() => resolve(false)} title={`Run ${pending?.label ?? "this action"} anyway?`} zIndexClass="z-[65]">
      <div className="space-y-4">
        <FailoverWarning action={pending?.label ? pending.label[0].toUpperCase() + pending.label.slice(1) : undefined} />
        {f && (
          <p className="text-xs text-muted">
            Current cellular load {formatBitrate(f.avgBps)} · baseline {formatBitrate(f.baselineBps)}
          </p>
        )}
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button variant="secondary" onClick={() => resolve(false)}>
            Cancel
          </Button>
          <Button variant="danger" onClick={() => resolve(true)}>
            Run it anyway
          </Button>
        </div>
      </div>
    </Modal>
  );
}
