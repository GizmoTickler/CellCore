import { useState } from "react";
import { Trash2 } from "lucide-react";
import { KV, KVGrid, Switch } from "@/components/ui";
import { StudioCard } from "@/components/shell/OrbitalPrimitives";
import { controlAntennaAlign } from "@/lib/api";
import { fmtSigned, formatWhen, NO_DATA } from "@/lib/format";
import { cardinalFromDeg } from "@/lib/rf";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import type { AntennaAlignState } from "@/types/cellcore";

const val = (v: number | null | undefined, unit = "", decimals = 0) =>
  v == null ? NO_DATA : `${fmtSigned(v, { decimals })}${unit ? ` ${unit}` : ""}`;

/** What the radio reports while aiming beyond the score, the azimuth marks, and the keep-awake switch. */
export function AimDetails({ align, keepAwake, onKeepAwake }: {
  align: AntennaAlignState | null;
  keepAwake: boolean;
  onKeepAwake: (next: boolean) => void;
}) {
  const setAntennaAlign = useWsStore((s) => s.setAntennaAlign);
  const [busy, setBusy] = useState(false);
  const live = align?.active ? align : null;
  const marks = [...(align?.marks ?? [])].sort((a, b) => b.score - a.score);

  async function change(body: { deleteMark?: string; clearMarks?: boolean }) {
    setBusy(true);
    try {
      const res = (await controlAntennaAlign({ active: true, keepAwake, ...body })) as { align?: AntennaAlignState };
      if (res?.align) setAntennaAlign(res.align);
    } catch (e) {
      useToastStore.getState().push("The mark was not removed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <StudioCard title="Marks & Radio Details" subtitle="Best direction first, and what the serving cell reports while you aim">
      <div className="space-y-3">
        {marks.length === 0 ? (
          <p className="text-xs text-muted">No marks yet. Point the antenna, wait for the score to settle, then mark the azimuth.</p>
        ) : (
          <div className="space-y-1.5">
            <ul className="divide-y divide-rule rounded-xl border border-rule bg-raised/60 text-xs">
              {marks.map((m) => (
                <li key={m.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
                  <span className="tabular font-mono text-ink">
                    {m.deg}° {cardinalFromDeg(m.deg)} · {m.score}/100
                  </span>
                  <span className="tabular font-mono text-muted">
                    {val(m.rsrp, "dBm")} · {val(m.sinr, "dB", 1)} · {formatWhen(m.ts * 1000)}
                  </span>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void change({ deleteMark: m.id })}
                    className="og-btn og-btn-sm !px-2"
                    aria-label={`Delete the mark at ${m.deg} degrees`}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden />
                  </button>
                </li>
              ))}
            </ul>
            <div className="flex justify-end">
              <button type="button" disabled={busy} onClick={() => void change({ clearMarks: true })} className="og-btn og-btn-sm">
                Delete all marks
              </button>
            </div>
          </div>
        )}

        <KVGrid className="[&_dd]:text-right [&_dt]:shrink-0">
          <KV label="Path loss">{val(live?.nr5gPathlossDb, "dB")}</KV>
          <KV label="Transmit power">{live?.nr5gTxPwr ? `${live.nr5gTxPwr} dBm` : NO_DATA}</KV>
          <KV label="Rank · MCS · CQI">
            {[live?.nr5gRi, live?.nr5gMcs, live?.nr5gCqi].map((v) => v ?? NO_DATA).join(" · ")}
          </KV>
          <KV label="Spread across antennas">{val(live?.rsrpSpread, "dB", 1)}</KV>
          <KV label="Pair difference (0/1, 2/3)">
            {val(live?.pair01Skew, "dB", 1)}, {val(live?.pair23Skew, "dB", 1)}
          </KV>
          <KV label="Layers per carrier">
            {live?.mimoLayers?.length ? live.mimoLayers.map((c) => `${c.band} ${c.dlLayers}`).join(", ") : NO_DATA}
          </KV>
        </KVGrid>

        <div className="rounded-xl border border-rule bg-raised/60 px-3 py-2.5">
          <Switch
            checked={keepAwake}
            onChange={onKeepAwake}
            label="Keep all four antennas measuring"
            description="The modem rests antennas 3 and 4 without traffic, so while this page is open the gateway downloads 32 KB a second from speed.cloudflare.com: about 115 MB an hour of mobile data."
          />
        </div>
      </div>
    </StudioCard>
  );
}
