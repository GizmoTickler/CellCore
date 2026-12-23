import { useCallback, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError } from "@/lib/api/client";
import { getCloudflaredStatus, getTailscaleStatus, getVpnPackages, getWarpStatus, getWireGuardStatus, runVpnPackageAction } from "@/lib/api";
import { useToastStore } from "@/stores/toast-store";
import type { CloudflaredView, TailscaleView, VpnPackages, WarpView } from "./types";

export const TS_KEY = ["vpn-tailscale"];
export const CF_KEY = ["vpn-cloudflared"];
export const WARP_KEY = ["vpn-warp"];
export const WARP_ACCOUNT_KEY = ["vpn-warp-account"];
export const PKG_KEY = ["vpn-packages"];

const IDLE_MS = 15_000;
/** While an installer runs its log is followed closely. */
const JOB_MS = 2_000;

export const useTailscale = () =>
  useQuery({ queryKey: TS_KEY, queryFn: () => getTailscaleStatus<TailscaleView>(), refetchInterval: IDLE_MS });
export const useWarp = () => useQuery({ queryKey: WARP_KEY, queryFn: () => getWarpStatus<WarpView>(), refetchInterval: IDLE_MS });
export const useWireGuard = () => useQuery({ queryKey: ["vpn-wireguard"], queryFn: getWireGuardStatus, refetchInterval: IDLE_MS });
/** The interface being there does not mean anything gets through: a recent handshake does. */
export const warpAnswers = (w: WarpView) => w.interface.up && w.interface.handshakeAge != null && w.interface.handshakeAge <= w.policy.staleSecs;
export const useCloudflared = () =>
  useQuery({
    queryKey: CF_KEY,
    queryFn: () => getCloudflaredStatus<CloudflaredView>(),
    refetchInterval: (q) => (q.state.data?.job?.job?.state === "running" ? JOB_MS : IDLE_MS),
  });
export const usePackages = () =>
  useQuery({
    queryKey: PKG_KEY,
    queryFn: () => getVpnPackages<VpnPackages>(),
    refetchInterval: (q) => (q.state.data?.job?.job?.state === "running" ? JOB_MS : 20_000),
  });

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x !== "") : []);

export type RunAction = ReturnType<typeof useTunnelAction>["run"];

/**
 * Runs one mutation at a time and reports it. Several VPN routes answer 200 with an `errors` or
 * `warnings` list when only part of the change worked; those are shown, not hidden behind "ok".
 */
export function useTunnelAction() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [busy, setBusy] = useState<string | null>(null);

  const run = useCallback(
    async <T,>(key: string, fn: () => Promise<T>, done: string | ((result: T) => string), refresh: string[][]): Promise<T | undefined> => {
      setBusy(key);
      try {
        const result = await fn();
        const extra = (result && typeof result === "object" ? result : {}) as { errors?: unknown; warnings?: unknown };
        const errors = strings(extra.errors);
        const warnings = strings(extra.warnings);
        const text = typeof done === "string" ? done : done(result);
        if (errors.length) push("Finished with errors", "error", errors.join("; "));
        else push(text, warnings.length ? "info" : "success", warnings.join(" ") || undefined);
        await Promise.all(refresh.map((queryKey) => qc.invalidateQueries({ queryKey })));
        return result;
      } catch (e) {
        if (e instanceof ApiError && e.status === 428) push("Not confirmed", "info", "Nothing was changed.");
        else push("Tunnel change failed", "error", e instanceof Error ? e.message : String(e));
        // Part of a multi-step change may have landed: show what the gateway has now.
        void Promise.all(refresh.map((queryKey) => qc.invalidateQueries({ queryKey })));
        return undefined;
      } finally {
        setBusy(null);
      }
    },
    [push, qc]
  );
  return { busy, run };
}

/** Starts an opkg job. The gateway can install and upgrade these packages; it cannot remove them. */
export const packageJob = (run: RunAction, name: string, action: "install" | "upgrade") =>
  run(`pkg-${name}`, () => runVpnPackageAction({ package: name, action }), `${name} ${action} started`, [PKG_KEY, TS_KEY]);

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/**
 * A form laid over live data: only what the user touched is kept, so a background refetch updates
 * the untouched fields and never the ones being edited. `changed` holds the real differences.
 */
export function useEdits<T extends object>(saved: T) {
  const [edits, setEdits] = useState<Partial<T>>({});
  const form = { ...saved, ...edits } as T;
  const changed = Object.fromEntries(
    Object.entries(edits).filter(([k, v]) => !same(v, saved[k as keyof T]))
  ) as Partial<T>;
  const set = <K extends keyof T>(key: K, value: T[K]) => setEdits((cur) => ({ ...cur, [key]: value }));
  /** After a save: drop the submitted values, keep anything typed since. */
  const settle = (sent: Partial<T>) =>
    setEdits((cur) => Object.fromEntries(Object.entries(cur).filter(([k, v]) => !(k in sent) || !same(v, sent[k as keyof T]))) as Partial<T>);
  return { form, set, changed, dirty: Object.keys(changed).length > 0, settle };
}
