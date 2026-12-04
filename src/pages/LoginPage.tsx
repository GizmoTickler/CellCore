import React, { useEffect, useState } from "react";
import { ArrowRight, Eye, EyeOff, Lock } from "lucide-react";
import { apiFetch } from "../lib/api";
import { playHudSuccess } from "../lib/hud-fx";
import { ratLabel } from "../lib/link-verdict.ts";
import { TIER_BARS, TIER_LABEL, overallTier, type SignalTier } from "../lib/signal.ts";
import { useAuthStore } from "../stores/auth-store";
import type { AuthStateResponse } from "../types/cellcore";
import { APP_VERSION, BrandMark } from "../components/brand";

/**
 * What the gateway shows before sign-in. Every field is optional: newer daemons publish only a
 * coarse signal tier and the radio technology, older ones the full RF summary. Nothing is
 * invented for a field that is missing.
 */
interface PublicPreview {
  operator?: string | null;
  rat?: string | null;
  /** Coarse tier published by daemons that no longer expose raw RF before sign-in. */
  signalTier?: string | null;
  tier?: string | null;
  mimo?: { rsrp?: Array<number | null>; sinr?: Array<number | null> } | null;
}

const PREVIEW_INTERVAL_MS = 10_000;

function mean(values: Array<number | null> | undefined): number | null {
  const nums = (values ?? []).filter((v): v is number => v != null && Number.isFinite(v));
  return nums.length ? Math.round((nums.reduce((a, b) => a + b, 0) / nums.length) * 10) / 10 : null;
}

function previewTier(p: PublicPreview | null): SignalTier | null {
  if (!p) return null;
  const named = String(p.signalTier ?? p.tier ?? "").toLowerCase();
  if (named === "excellent" || named === "strong" || named === "fair" || named === "weak") return named;
  return overallTier(mean(p.mimo?.rsrp), mean(p.mimo?.sinr));
}

/** Polls the public status line while the page is visible; a hidden tab makes no requests. */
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
        const res = await apiFetch<PublicPreview>("/api/v1/public/preview", { skipAuthRedirect: true });
        if (!active) return;
        // An answer without any of the known fields is not a status (an HTML page from a proxy,
        // an empty object): say "unavailable" rather than "no signal".
        const usable = res && typeof res === "object" && ["operator", "rat", "signalTier", "tier", "mimo"].some((k) => k in res);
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
  const bars = tier ? TIER_BARS[tier] : 0;
  const rat = data?.rat ? ratLabel(data.rat) : null;
  const operator = data?.operator?.trim() || null;
  const text = failed && !data
    ? "Gateway status unavailable"
    : !data
      ? "Checking the gateway…"
      : tier
        ? `${TIER_LABEL[tier]}${rat ? ` ${rat}` : ""} signal${operator ? ` · ${operator}` : ""}`
        : rat || operator
          ? [rat, operator].filter(Boolean).join(" · ")
          : "No cellular signal reported";
  return (
    <div className="flex items-center gap-3 rounded-2xl border border-line bg-sunk px-4 py-3" role="status" aria-live="polite">
      <span className="flex h-5 items-end gap-[3px]" aria-hidden>
        {[1, 2, 3, 4].map((n) => (
          <span
            key={n}
            className={n <= bars ? (tier === "weak" ? "bg-crimson" : tier === "fair" ? "bg-saffron" : "bg-jade") : "bg-line-strong"}
            style={{ width: 4, height: 5 + n * 4, borderRadius: 2 }}
          />
        ))}
      </span>
      <span className="min-w-0">
        <span className="block text-[11px] font-bold uppercase tracking-[0.12em] text-muted">Gateway</span>
        <span className="block truncate text-[13.5px] font-semibold text-ink">{text}</span>
      </span>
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
      const res = await apiFetch<AuthStateResponse>("/api/v1/auth/login", {
        method: "POST",
        skipAuthRedirect: true,
        body: JSON.stringify({ password }),
      });
      if (res?.status === "success" || res?.state === "success") {
        playHudSuccess();
        setAuthenticated(true, res.token, res.csrfToken ?? null);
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
    <main className="min-h-screen flex flex-col items-center justify-center px-5 py-10">
      <div className="w-full max-w-sm">
        <div className="flex items-center gap-3">
          <BrandMark className="h-10 w-10" />
          <div className="leading-tight">
            <div className="qm-display text-[1.2rem] font-semibold text-ink">CellCore</div>
            <div className="text-[12px] text-muted">Gateway console{APP_VERSION ? ` · ${APP_VERSION}` : ""}</div>
          </div>
        </div>

        <div className="qm-card mt-6 p-6 sm:p-7">
          <h1 className="qm-display text-[1.9rem] font-semibold leading-tight text-ink">Sign in</h1>
          <p id="qm-password-hint" className="mt-2 text-[13.5px] text-ink-2">
            Enter the administrator password. It is the same password as the gateway&apos;s <span className="font-mono text-[12.5px]">root</span> account over SSH.
          </p>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            {/* Lets password managers file the credential under the right account. */}
            <input type="text" name="username" autoComplete="username" value="root" readOnly hidden />
            <div>
              <label className="block text-[12.5px] font-semibold mb-1.5 text-ink-2" htmlFor="qm-password">
                Administrator password
              </label>
              <div className="relative">
                <Lock className="h-4 w-4 text-muted absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden />
                <input
                  id="qm-password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  autoFocus={typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(min-width: 1024px)").matches}
                  value={password}
                  onChange={(e: React.ChangeEvent<HTMLInputElement>) => setPassword(e.target.value)}
                  className="qm-field w-full h-12 rounded-xl border border-line bg-raised pl-10 pr-12 text-[16px] text-ink focus:outline-none focus:ring-4 focus:ring-ember/15 focus:border-ember transition-colors"
                  aria-invalid={Boolean(error)}
                  aria-describedby={error ? "qm-login-error qm-password-hint" : "qm-password-hint"}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  aria-pressed={showPassword}
                  className="absolute right-1 top-1/2 -translate-y-1/2 flex h-10 w-10 items-center justify-center rounded-full text-muted hover:text-ink hover:bg-sunk cursor-pointer"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {error && (
              <div id="qm-login-error" role="alert" className="rounded-xl bg-crimson-soft px-3.5 py-2.5 text-[13px] font-medium text-crimson-ink">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="qm-btn qm-sun-ink inline-flex h-12 w-full items-center justify-center gap-1.5 rounded-2xl text-[14.5px] font-semibold text-on-ember cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {submitting ? "Signing in…" : "Sign in"}
              {!submitting && <ArrowRight className="h-4 w-4" aria-hidden />}
            </button>
          </form>
        </div>

        <div className="mt-4">
          <GatewayStatus />
        </div>
      </div>
    </main>
  );
}
