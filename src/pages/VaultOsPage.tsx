import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Archive,
  Bell,
  Compass,
  Cpu,
  FileText,
  HardDrive,
  KeyRound,
  Lock,
  ShieldCheck,
  Terminal,
  Wrench,
} from "lucide-react";
import {
  applySecurityHarden,
  getAcmeStatus,
  getApiTokens,
  getAuditLog,
  getFirmwareAbStatus,
  getLinkwatch,
  getNotifyConfig,
  getSafeMode,
  getSecurityAudit,
  getSmsInbox,
  getSystemInternals,
  getSystemOta,
  getTotpStatus,
} from "@/lib/api";
import { formatBinaryBytes, NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { MetricTile, StatusPill, StudioCard, StudioSplit } from "@/components/shell/OrbitalPrimitives";
import { useGatewayStore } from "@/stores/gateway-store";
import { useSubRoute } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { AdminOsSheets, type AdminOsSheetMode } from "./vault/AdminOsSheets";
import { FirmwareOtaSheet, type FirmwareSheetTab } from "./vault/FirmwareOtaSheet";
import { SiliconToolsPanel } from "./vault/SiliconToolsPanel";
import { VaultInspectorSheets, type VaultSheetMode } from "./vault/VaultInspectorSheets";

type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = NO_DATA): string => (typeof v === "string" && v.trim() ? v : fb);
const n = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

export function VaultOsPage() {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const openWizard = useGatewayStore((st) => st.openWizard);
  const [subRoute] = useSubRoute(
    "/appliance",
    ["overview", "ota", "ab", "acme", "totp", "tokens", "security", "identity", "linkwatch", "alerts", "sms", "audit", "backup", "os", "admin", "prefs"] as const,
    "overview"
  );
  const [busy, setBusy] = useState<string | null>(null);
  const [fwTab, setFwTab] = useState<FirmwareSheetTab | null>(null);
  const [vaultSheet, setVaultSheet] = useState<VaultSheetMode | null>(null);
  const [adminSheet, setAdminSheet] = useState<AdminOsSheetMode | null>(null);

  useEffect(() => {
    if (subRoute === "ota") setFwTab("ota");
    else if (subRoute === "ab") setFwTab("ab");
    else if (subRoute === "acme") setVaultSheet("acme");
    else if (subRoute === "totp") setVaultSheet("totp");
    else if (subRoute === "tokens") setVaultSheet("tokens");
    else if (subRoute === "security" || subRoute === "identity") setVaultSheet("identity");
    else if (subRoute === "linkwatch") setVaultSheet("linkwatch");
    else if (subRoute === "alerts" || subRoute === "sms") setVaultSheet("notify");
    else if (subRoute === "audit") setAdminSheet("audit");
    else if (subRoute === "backup") setAdminSheet("backup");
    else if (subRoute === "os" || subRoute === "prefs") setAdminSheet("internals");
    else if (subRoute === "admin") setAdminSheet("openwrt");
  }, [subRoute]);

  const secQ = useQuery({ queryKey: ["security-audit"], queryFn: () => getSecurityAudit<Rec>() });
  const fwQ = useQuery({ queryKey: ["firmware-ab"], queryFn: () => getFirmwareAbStatus() });
  const otaQ = useQuery({ queryKey: ["system-ota"], queryFn: () => getSystemOta() });
  const acmeQ = useQuery({ queryKey: ["acme-status"], queryFn: () => getAcmeStatus<Rec>() });
  const totpQ = useQuery({ queryKey: ["totp-status"], queryFn: () => getTotpStatus() });
  const tokQ = useQuery({ queryKey: ["api-tokens"], queryFn: () => getApiTokens<Rec>() });
  const lwQ = useQuery({ queryKey: ["linkwatch"], queryFn: () => getLinkwatch<Rec>() });
  const notQ = useQuery({ queryKey: ["notify-cfg"], queryFn: () => getNotifyConfig<Rec>() });
  const smsQ = useQuery({ queryKey: ["sms-inbox"], queryFn: () => getSmsInbox<Rec>() });
  const intQ = useQuery({ queryKey: ["sys-internals"], queryFn: () => getSystemInternals<Rec>() });
  const safeQ = useQuery({ queryKey: ["sys-safemode"], queryFn: () => getSafeMode<Rec>() });
  const audQ = useQuery({ queryKey: ["audit-log-summary"], queryFn: () => getAuditLog<Rec>("?limit=5") });

  const audit = rec(secQ.data?.audit ?? secQ.data);
  const checks = arr(audit.checks);
  const passed = n(audit.passed) ?? 0;
  const total = n(audit.total) ?? checks.length;
  const scorePct = n(audit.scorePct) ?? (total > 0 ? Math.round((passed / total) * 100) : 0);

  const fw = fwQ.data;
  const activeCert = rec(acmeQ.data?.activeCert ?? acmeQ.data?.cert);
  const internals = rec(intQ.data);
  const safeMode = rec(safeQ.data);

  const harden = async (action: string, label: string) => {
    setBusy(action);
    try {
      await applySecurityHarden({ action });
      push(`${label} applied`, "success");
      void qc.invalidateQueries({ queryKey: ["security-audit"] });
    } catch (e) {
      push("Hardening failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const mainCol = (
    <>
      <QueryErrorBanner title="Security posture unavailable" error={secQ.error} onRetry={() => void secQ.refetch()} />

      <StudioCard
        title="Appliance Hardening Posture"
        subtitle="11-check embedded security baseline (TLS, auth, SSH, firewall, tokens, secrets)"
        badge={
          <StatusPill tone={scorePct === 100 ? "good" : scorePct >= 75 ? "warn" : "bad"} dot>
            <span className="tabular">
              {passed}/{total || 11} ({scorePct}%)
            </span>
          </StatusPill>
        }
        action={
          <button
            type="button"
            disabled={busy != null || scorePct === 100}
            onClick={() => void harden("recommended", "Recommended hardening")}
            className="og-btn og-btn-primary og-btn-sm"
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden />
            {busy === "recommended" ? "Hardening…" : "Harden Recommended"}
          </button>
        }
      >
        <div className="grid min-h-[260px] grid-cols-1 gap-2 sm:grid-cols-2">
          {secQ.isLoading && checks.length === 0
            ? Array.from({ length: 8 }).map((_, i) => (
                <div key={i} className="h-[62px] rounded-xl border border-rule bg-raised/40" aria-hidden />
              ))
            : checks.map((c) => {
            const id = s(c.id);
            const status = s(c.status, "warn");
            const fix = typeof c.fixAction === "string" && c.fixAction ? c.fixAction : null;
            return (
              <div key={id} className="flex items-start justify-between gap-2 rounded-xl border border-rule bg-raised/60 p-2.5 text-xs">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <StatusPill tone={status === "pass" ? "good" : status === "fail" ? "bad" : status === "unknown" ? "neutral" : "warn"}>
                      {status.toUpperCase()}
                    </StatusPill>
                    <span className="truncate font-semibold text-ink">{s(c.title)}</span>
                  </div>
                  <p className="mt-1 text-[11px] text-muted">{s(c.detail)}</p>
                </div>
                {fix && status !== "pass" && (
                  <button
                    type="button"
                    disabled={busy != null}
                    onClick={() => void harden(fix, s(c.title))}
                    className="og-btn og-btn-sm shrink-0"
                  >
                    Fix
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </StudioCard>

      <StudioCard
        title="SDX75 A/B Firmware Banks & Signed OTA"
        subtitle="22-partition SLOT-A / SLOT-B UBIFS images & Ed25519-signed standalone bundle & OTA feed"
        badge={
          <StatusPill tone={fw?.trialBootActive ? "warn" : "good"} dot mono>
            {fw?.activeSlot ? `ACTIVE ${fw.activeSlot.toUpperCase()}` : "SLOT N/A"}
          </StatusPill>
        }
        action={
          <div className="flex items-center gap-1.5">
            <button type="button" onClick={() => setFwTab("ab")} className="og-btn og-btn-sm">
              <HardDrive className="h-3.5 w-3.5" aria-hidden />
              A/B Flash
            </button>
            <button type="button" onClick={() => setFwTab("ota")} className="og-btn og-btn-primary og-btn-sm">
              OTA &amp; Packages
            </button>
          </div>
        }
      >
        <QueryErrorBanner title="Firmware A/B status unavailable" error={fwQ.error} onRetry={() => void fwQ.refetch()} className="mb-3" />
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile
            label="SLOT-A"
            value={fw?.activeSlot === "_a" ? "Active" : "Standby"}
            hint={fw?.slotAUnbootable ? "Unbootable" : "Bootable"}
            tone={fw?.slotAUnbootable ? "bad" : fw?.activeSlot === "_a" ? "good" : "neutral"}
          />
          <MetricTile
            label="SLOT-B"
            value={fw?.activeSlot === "_b" ? "Active" : "Standby"}
            hint={fw?.slotBUnbootable ? "Unbootable" : "Bootable"}
            tone={fw?.slotBUnbootable ? "bad" : fw?.activeSlot === "_b" ? "good" : "neutral"}
          />
          <MetricTile label="A/B Partitions" value={fw?.abBaseCount ?? 22} hint={`${fw?.totalMtds ?? 0} total MTDs`} />
          <MetricTile
            label="OTA Feed"
            value={s(otaQ.data?.availableVersion ?? otaQ.data?.installedVersion ?? otaQ.data?.daemonVersion, "Up to date")}
            mono
          />
        </div>
      </StudioCard>

      <StudioCard title="Identity, Certificates, Tokens & Alerts" subtitle="GTS/ZoneCore ACME, RFC 6238 TOTP MFA, scoped tokens, LinkWatch & SMS">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          <button type="button" onClick={() => setVaultSheet("acme")} className="og-card flex flex-col items-start p-3 text-left hover:border-rule-strong">
            <div className="flex w-full items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
                <Lock className="h-3.5 w-3.5 text-accent" aria-hidden />
                ACME TLS Cert
              </span>
              <StatusPill tone={activeCert.daysRemaining != null ? "good" : "neutral"}>
                <span className="tabular">{n(activeCert.daysRemaining) != null ? `${activeCert.daysRemaining}d` : "Self"}</span>
              </StatusPill>
            </div>
            <span className="mt-1 truncate font-mono text-[11px] text-muted">{s(activeCert.issuer, "Configure ACME / DNS-01")}</span>
          </button>

          <button type="button" onClick={() => setVaultSheet("totp")} className="og-card flex flex-col items-start p-3 text-left hover:border-rule-strong">
            <div className="flex w-full items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
                <ShieldCheck className="h-3.5 w-3.5 text-accent" aria-hidden />
                TOTP Step-Up MFA
              </span>
              <StatusPill tone={totpQ.data?.enabled ? "good" : "warn"}>
                {totpQ.data?.enabled ? "Enabled" : "Off"}
              </StatusPill>
            </div>
            <span className="mt-1 text-[11px] text-muted">
              <span className="tabular">{totpQ.data?.recoveryCodesRemaining ?? 0}</span> recovery codes left
            </span>
          </button>

          <button type="button" onClick={() => setVaultSheet("tokens")} className="og-card flex flex-col items-start p-3 text-left hover:border-rule-strong">
            <div className="flex w-full items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
                <KeyRound className="h-3.5 w-3.5 text-accent" aria-hidden />
                API Tokens
              </span>
              <StatusPill tone="neutral">
                <span className="tabular">{arr(tokQ.data?.tokens).length}</span>
              </StatusPill>
            </div>
            <span className="mt-1 text-[11px] text-muted">Scoped read/admin bearer tokens</span>
          </button>

          <button type="button" onClick={() => setVaultSheet("identity")} className="og-card flex flex-col items-start p-3 text-left hover:border-rule-strong">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
              <Cpu className="h-3.5 w-3.5 text-accent" aria-hidden />
              Password &amp; Modem IMEI
            </span>
            <span className="mt-1 text-[11px] text-muted">Admin password, IMEI/ICCID secrets</span>
          </button>

          <button type="button" onClick={() => setVaultSheet("linkwatch")} className="og-card flex flex-col items-start p-3 text-left hover:border-rule-strong">
            <div className="flex w-full items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
                <Activity className="h-3.5 w-3.5 text-accent" aria-hidden />
                LinkWatch Ladder
              </span>
              <StatusPill tone={lwQ.data?.enabled ? "good" : "neutral"}>{lwQ.data?.enabled ? "Armed" : "Off"}</StatusPill>
            </div>
            <span className="mt-1 text-[11px] text-muted">Self-healing recovery thresholds</span>
          </button>

          <button type="button" onClick={() => setVaultSheet("notify")} className="og-card flex flex-col items-start p-3 text-left hover:border-rule-strong">
            <div className="flex w-full items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
                <Bell className="h-3.5 w-3.5 text-accent" aria-hidden />
                Alerts &amp; SMS Inbox
              </span>
              <StatusPill tone="neutral">
                <span className="tabular">{arr(smsQ.data?.messages).length} SMS</span>
              </StatusPill>
            </div>
            <span className="mt-1 text-[11px] text-muted">
              {Boolean(rec(notQ.data?.config).enabled ?? notQ.data?.enabled) ? "Alert sinks active" : "Configure webhooks, ntfy, SMTP & SMS"}
            </span>
          </button>
        </div>
      </StudioCard>

      <SiliconToolsPanel />
    </>
  );

  const inspectorCol = (
    <StudioCard
      title="Appliance OS, Audit & Backup"
      subtitle="Appliance OS control, diagnostics, Prometheus metrics & config bundles"
      badge={safeMode.active ? <StatusPill tone="warn">SAFE MODE</StatusPill> : undefined}
    >
      <div className="mb-3 grid grid-cols-2 gap-2">
        <MetricTile
          label="usrdata Free"
          value={formatBinaryBytes(n(internals.usrdataAvailBytes))}
          hint={`of ${formatBinaryBytes(n(internals.usrdataTotalBytes))}`}
        />
        <MetricTile
          label="Conntrack"
          value={n(internals.conntrackCount) != null ? `${internals.conntrackCount}` : NO_DATA}
          hint={`max ${n(internals.conntrackMax) ?? NO_DATA}`}
        />
      </div>
      <div className="space-y-2">
        <button type="button" onClick={() => openWizard()} className="og-btn og-btn-primary w-full justify-between">
          <span className="inline-flex items-center gap-2">
            <Compass className="h-4 w-4" aria-hidden />
            Run Setup Wizard
          </span>
        </button>
        <button type="button" onClick={() => setAdminSheet("audit")} className="og-btn w-full justify-between">
          <span className="inline-flex items-center gap-2">
            <FileText className="h-4 w-4 text-accent" aria-hidden />
            Audit Log, Diagnostics &amp; Metrics
          </span>
          <span className="tabular font-mono text-[11px] text-muted">{arr(audQ.data?.entries).length}+</span>
        </button>
        <button type="button" onClick={() => setAdminSheet("backup")} className="og-btn w-full justify-between">
          <span className="inline-flex items-center gap-2">
            <Archive className="h-4 w-4 text-accent" aria-hidden />
            Config Backup &amp; Restore
          </span>
        </button>
        <button type="button" onClick={() => setAdminSheet("internals")} className="og-btn w-full justify-between">
          <span className="inline-flex items-center gap-2">
            <Wrench className="h-4 w-4 text-accent" aria-hidden />
            Internals, Maintenance &amp; Reboot
          </span>
        </button>
        <button type="button" onClick={() => setAdminSheet("openwrt")} className="og-btn w-full justify-between">
          <span className="inline-flex items-center gap-2">
            <Terminal className="h-4 w-4 text-accent" aria-hidden />
            System OS (Hostname, SSH Keys &amp; Processes)
          </span>
        </button>
      </div>
    </StudioCard>
  );

  return (
    <div className="space-y-4">
      <StudioSplit main={mainCol} inspector={inspectorCol} />
      <FirmwareOtaSheet open={fwTab != null} initialTab={fwTab ?? "ab"} onClose={() => setFwTab(null)} />
      <VaultInspectorSheets open={vaultSheet != null} mode={vaultSheet ?? "acme"} onClose={() => setVaultSheet(null)} />
      <AdminOsSheets open={adminSheet != null} mode={adminSheet ?? "audit"} onClose={() => setAdminSheet(null)} />
    </div>
  );
}
