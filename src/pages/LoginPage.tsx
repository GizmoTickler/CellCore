import React, { useEffect, useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import { APP_VERSION, BrandMark } from "@/components/brand";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { getPublicPreview, loginSession } from "@/lib/api";
import { ratLabel } from "@/lib/link-verdict.ts";
import { TIER_LABEL, type SignalTier } from "@/lib/signal.ts";
import { useAuthStore } from "@/stores/auth-store";

interface PublicPreview {
  rat?: string | null;
  signalTier?: string | null;
}

const PREVIEW_INTERVAL_MS = 10_000;

function previewTier(p: PublicPreview | null): SignalTier | null {
  const t = p?.signalTier;
  return t === "excellent" || t === "strong" || t === "fair" || t === "weak" ? t : null;
}

function usePublicPreview(): { data: PublicPreview | null; failed: boolean } {
  const [data, setData] = useState<PublicPreview | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let active = true;
    let timer = 0;
    const load = async () => {
      window.clearTimeout(timer);
      if (document.visibilityState !== "visible") return;
      try {
        const res = await getPublicPreview<PublicPreview>();
        if (!active) return;
        const usable =
          res && typeof res === "object" && ["rat", "signalTier"].some((k) => k in res);
        setData(usable ? res : null);
        setFailed(!usable);
      } catch {
        if (!active) return;
        setFailed(true);
      }
      timer = window.setTimeout(load, PREVIEW_INTERVAL_MS);
    };
    const onVisibility = () => {
      if (document.visibilityState === "visible") void load();
      else window.clearTimeout(timer);
    };
    void load();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      active = false;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);
  return { data, failed };
}

function GatewayStatus() {
  const { data, failed } = usePublicPreview();
  const tier = previewTier(data);
  const rat = data?.rat ? ratLabel(data.rat) : null;
  const tone = !data ? "neutral" : tier === "weak" ? "bad" : tier === "fair" ? "warn" : tier ? "good" : "neutral";
  const text =
    failed && !data
      ? "Gateway status unavailable"
      : !data
        ? "Checking gateway…"
        : tier
          ? `${rat ? `${rat} · ` : ""}${TIER_LABEL[tier]} signal`
          : rat
            ? rat
            : "No cellular signal reported";
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted" role="status" aria-live="polite">
      <StatusPill tone={tone} dot mono>
        {typeof window !== "undefined" ? window.location.host : "cellcore"}
      </StatusPill>
      <span className="truncate">{text}</span>
    </div>
  );
}

export function LoginPage({ onSuccess }: { onSuccess?: () => void }) {
  const setAuthenticated = useAuthStore((s) => s.setAuthenticated);
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!password) {
      setError("Enter administrator password");
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      const res = await loginSession(password);
      if (res?.status === "success" || res?.state === "success") {
        setAuthenticated(true, res.csrfToken ?? null);
        onSuccess?.();
      } else {
        setError(res?.error || res?.message || "Invalid administrator password");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="flex min-h-dvh flex-col items-center justify-center bg-paper px-4 py-10">
      <div className="og-glass w-full max-w-[420px] rounded-2xl p-6 sm:p-7">
        <div className="flex items-center gap-2.5">
          <BrandMark className="h-7 w-7 text-accent" />
          <div>
            <h1 className="text-lg font-semibold tracking-[-0.02em] text-ink">CellCore</h1>
            <p className="text-[11px] text-muted">Orbital Glass Studio v2 · SDX75 Gateway</p>
          </div>
        </div>
        <GatewayStatus />

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <input type="text" name="username" autoComplete="username" value="root" readOnly hidden />
          {error && (
            <div id="cellcore-login-error" role="alert" className="rounded-xl border border-bad/40 bg-bad-soft px-3 py-2 text-xs font-medium text-bad-ink">
              {error}
            </div>
          )}
          <div>
            <label className="mb-1.5 block text-xs font-medium text-ink-2" htmlFor="cellcore-password">
              Administrator password
            </label>
            <div className="relative">
              <input
                id="cellcore-password"
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                autoFocus={typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(min-width: 1024px)").matches}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="og-input !h-11 !pr-12"
                aria-invalid={Boolean(error)}
                aria-describedby={error ? "cellcore-login-error cellcore-password-hint" : "cellcore-password-hint"}
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                aria-pressed={showPassword}
                className="absolute right-0 top-0 grid h-11 w-11 cursor-pointer place-items-center rounded-lg text-muted hover:text-ink"
              >
                {showPassword ? <EyeOff className="h-4 w-4" aria-hidden /> : <Eye className="h-4 w-4" aria-hidden />}
              </button>
            </div>
            <p id="cellcore-password-hint" className="mt-1.5 text-xs text-muted">
              Matches the gateway&apos;s <code className="font-mono text-ink-2">root</code> SSH password.
            </p>
          </div>
          <button type="submit" disabled={submitting} className="og-btn og-btn-primary !h-11 w-full">
            {submitting ? "Signing in…" : "Sign in"}
          </button>
        </form>

        <p className="mt-6 font-mono text-[11px] text-muted">
          CellCore{APP_VERSION ? ` v${APP_VERSION}` : " v4.1.0"}
        </p>
      </div>
    </main>
  );
}
