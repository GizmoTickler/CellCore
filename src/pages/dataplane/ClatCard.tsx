import { useQuery } from "@tanstack/react-query";
import { getClatStatus, saveClatConfig } from "@/lib/api/dataplane";
import { NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { MetricTile, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { Disclosure, Rows, SelectField, TextField } from "./form";
import { useAction, useDraft } from "./use-form";

const PREFIX_SOURCE: Record<string, string> = { pref64: "Router advertisement", rfc7050: "DNS discovery", fallback: "Fallback prefix", none: "Not found" };
const count = (n: number | undefined) => n?.toLocaleString("en-US") ?? NO_DATA;

export function ClatCard() {
  const { busy, run } = useAction("IPv4 translation change failed");
  const q = useQuery({ queryKey: ["dataplane-clat"], queryFn: getClatStatus, refetchInterval: 10_000 });
  const rt = q.data?.runtime;
  const { value: v, dirty, set, reset } = useDraft(q.data?.config);
  const ifaceError = v && !/^clat[A-Za-z0-9_-]{0,11}$/.test(v.iface.trim()) ? "Starts with clat, 15 characters at most" : undefined;
  const save = () =>
    v && void run("save", () => saveClatConfig({ mode: v.mode, iface: v.iface.trim(), fallbackNat64Prefix: v.fallbackNat64Prefix.trim() }), "IPv4 translation saved", ["dataplane-clat"], reset);

  return (
    <StudioCard
      title="IPv4 over IPv6 (464XLAT)"
      subtitle="Carries IPv4 traffic when the carrier gives only an IPv6 address"
      badge={<StatusPill tone={rt?.active ? "good" : "neutral"} dot>{!rt ? NO_DATA : rt.active ? "Translating" : "Not needed or off"}</StatusPill>}
    >
      <QueryErrorBanner title="IPv4 translation status unavailable" error={q.error} onRetry={() => void q.refetch()} className="mb-3" />
      <div className="mb-3 grid grid-cols-2 gap-2.5">
        <MetricTile label="IPv4 packets out" value={count(rt?.txV4ToV6Packets)} />
        <MetricTile label="IPv4 packets in" value={count(rt?.rxV6ToV4Packets)} hint={rt ? `${count(rt.translateErrors)} errors` : undefined} tone={rt?.translateErrors ? "warn" : "neutral"} />
      </div>
      {rt?.lastError && <p className="mb-3 break-words rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-xs text-warn-ink">{rt.lastError}</p>}
      <Rows
        className="mb-3"
        items={[
          ["Local IPv4 address", rt?.localV4],
          ["Local IPv6 address", rt?.localV6 ? <span className="break-all">{rt.localV6}</span> : null],
          ["Carrier prefix", rt?.nat64Prefix],
          ["Prefix found by", rt ? PREFIX_SOURCE[rt.nat64Source] ?? rt.nat64Source : null],
          ["Interfaces", rt?.wanIface ? `${rt.iface} over ${rt.wanIface}` : rt?.iface],
          ["MTU", rt?.mtu],
        ]}
      />
      {v && (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); if (!ifaceError) save(); }}>
          <SelectField label="Translate IPv4" value={v.mode} onChange={(mode) => set({ mode })} options={[["auto", "Only when the carrier gives no IPv4"], ["forced", "Always"], ["off", "Never"]]} />
          <Disclosure title="Translation details">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <TextField label="Fallback prefix" value={v.fallbackNat64Prefix} onChange={(fallbackNat64Prefix) => set({ fallbackNat64Prefix })} placeholder="64:ff9b::/96" hint="Used when the carrier announces none" />
              <TextField label="Tunnel interface" value={v.iface} onChange={(iface) => set({ iface })} error={ifaceError} />
            </div>
          </Disclosure>
          <div className="flex justify-end gap-1.5">
            {dirty && <button type="button" disabled={busy != null} onClick={reset} className="og-btn og-btn-ghost og-btn-sm">Discard</button>}
            <button type="submit" disabled={busy != null || !dirty || Boolean(ifaceError)} className="og-btn og-btn-primary og-btn-sm">{busy ? "Saving…" : "Save translation"}</button>
          </div>
        </form>
      )}
    </StudioCard>
  );
}
