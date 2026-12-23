import { Plus, SlidersHorizontal } from "lucide-react";
import { setProfilePause } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import type { QuecProfileItem } from "@/types/cellcore";
import { canonicalPdp, isPaused, PDP_OPTIONS, type CellularProfilesView } from "./cellular-actions";
import { useAction } from "./use-form";

function details(p: QuecProfileItem): string {
  return [
    PDP_OPTIONS.find(([v]) => v === canonicalPdp(p.pdp_type))?.[1],
    p.iccid && p.iccid !== "*" ? `SIM ending ${p.iccid.slice(-4)}` : "Any SIM",
    p.lte_bands && `LTE bands ${p.lte_bands.replace(/:/g, ", ")}`,
    p.sa_nr5g_bands && `5G bands ${p.sa_nr5g_bands.replace(/:/g, ", ")}`,
    p.nsa_nr5g_bands && `5G non-standalone bands ${p.nsa_nr5g_bands.replace(/:/g, ", ")}`,
    p.ttl && p.ttl !== "0" && `TTL ${p.ttl}`,
    p.mbn_profile,
    p.mobile_provider && p.mobile_provider !== "Other" && p.mobile_provider,
    p.imei && "IMEI set",
  ].filter(Boolean).join(" · ");
}

export function ProfilesCard({ data, loading, error, onRetry, onAdd, onEdit, onMbn }: {
  data: CellularProfilesView | undefined;
  loading: boolean;
  error: unknown;
  onRetry: () => void;
  onAdd: () => void;
  onEdit: (p: QuecProfileItem) => void;
  onMbn: () => void;
}) {
  const { busy, run } = useAction("Profile change failed");
  const profiles = data?.profiles ?? [];
  const mbn = data?.mbnProfiles?.find((m) => m.activated) ?? data?.mbnProfiles?.find((m) => m.selected);
  return (
    <StudioCard
      title="Dual-SIM, APN & MBN Profiles"
      subtitle={`Carrier profile in use: ${mbn?.name ?? NO_DATA}${data?.mbnAutoSel ? " (chosen by SIM)" : ""}`}
      action={
        <>
          <button type="button" onClick={onMbn} className="og-btn og-btn-sm">
            <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden />Carrier profile
          </button>
          <button type="button" onClick={onAdd} className="og-btn og-btn-primary og-btn-sm">
            <Plus className="h-3.5 w-3.5" aria-hidden />Add APN
          </button>
        </>
      }
    >
      <QueryErrorBanner title="Cellular profiles unavailable" error={error} onRetry={onRetry} className="mb-3" />
      {(data?.warnings ?? []).map((w) => (
        <p key={w} className="mb-2 rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-xs text-warn-ink">{w}</p>
      ))}
      {profiles.length === 0 ? (
        <p className="rounded-xl border border-rule bg-fill/40 px-3 py-4 text-center text-xs text-muted">
          {loading ? "Loading profiles…" : error ? "Profiles could not be read." : "No APN profiles yet. The modem keeps the APN it has."}
        </p>
      ) : (
        <ul className="space-y-2">
          {profiles.map((p, i) => {
            const index = p.index ?? i;
            const paused = isPaused(p);
            return (
              <li key={index} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-raised/60 p-2.5 text-xs">
                <div className="min-w-0 flex-1 basis-56">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-semibold text-ink">{p.name}</span>
                    <StatusPill tone={paused ? "warn" : index === data?.profileInUse ? "good" : "neutral"}>{paused ? "Paused" : index === data?.profileInUse ? "Used for this SIM" : "Stored"}</StatusPill>
                  </div>
                  <div className="mt-0.5 break-all font-mono text-ink-2">{p.apn || NO_DATA}</div>
                  <div className="mt-0.5 text-[11px] text-muted">{details(p)}</div>
                </div>
                <div className="flex gap-1">
                  <button
                    type="button"
                    disabled={busy != null}
                    aria-label={`${paused ? "Resume" : "Pause"} ${p.name}`}
                    onClick={() => void run(`pause-${index}`, () => setProfilePause({ index, paused: !paused }), () => (paused ? { title: "Profile resumed" } : { title: "Profile paused", detail: "The modem keeps the APN it has now.", tone: "info" }), ["cellular-profiles"])}
                    className="og-btn og-btn-ghost og-btn-sm"
                  >
                    {paused ? "Resume" : "Pause"}
                  </button>
                  <button type="button" aria-label={`Edit ${p.name}`} onClick={() => onEdit(p)} className="og-btn og-btn-sm">Edit</button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </StudioCard>
  );
}
