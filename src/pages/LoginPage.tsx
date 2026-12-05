import React, { useEffect, useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import { apiFetch } from "../lib/api";
import { ratLabel } from "../lib/link-verdict.ts";
import { TIER_LABEL, overallTier, type SignalTier } from "../lib/signal.ts";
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

/** One line under the brand: what the gateway reports before sign-in. No box, no glyph. */
function GatewayStatus() {
  const { data, failed } = usePublicPreview();
  const tier = previewTier(data);
  const rat = data?.rat ? ratLabel(data.rat) : null;
  const operator = data?.operator?.trim() || null;
  const tone = !data ? "muted" : tier === "weak" ? "bad" : tier === "fair" ? "warn" : tier ? "good" : "muted";
  const text = failed && !data
    ? "Gateway status unavailable"
    : !data
      ? "Checking the gateway…"
      : tier
        ? `${[operator, rat].filter(Boolean).join(" ")}${operator || rat ? " · " : ""}${TIER_LABEL[tier]} signal`
        : rat || operator
          ? [operator, rat].filter(Boolean).join(" ")
          : "No cellular signal reported";
  return (
    <p className="mt-1.5 flex items-center gap-2 text-xs text-muted" role="status" aria-live="polite">
      <span className="qm-dot" data-tone={tone} data-hollow={!data ? "" : undefined} aria-hidden />
      <span className="truncate">
        {typeof window !== "undefined" && <span className="qm-fig font-normal">{window.location.host}</span>} · {text}
      </span>
    </p>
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
    <main className="flex min-h-dvh flex-col items-center bg-paper px-5 pb-8 pt-12 lg:justify-center lg:pt-8">
      <div className="w-full max-w-[400px] lg:-mt-16">
        <div className="flex items-center gap-2.5">
          <BrandMark className="h-7 w-7 text-accent" />
          <h1 className="text-lg font-semibold tracking-[-0.02em] text-ink">CellCore</h1>
        </div>
        <GatewayStatus />

        <form onSubmit={handleSubmit} className="mt-8">
          {/* Lets password managers file the credential under the right account. */}
          <input type="text" name="username" autoComplete="username" value="root" readOnly hidden />
          {error && (
            <div id="qm-login-error" role="alert" className="qm-callout mb-4" data-tone="bad">
              <span className="qm-dot mt-[5px]" data-tone="bad" aria-hidden />
              <span className="min-w-0 flex-1 font-[550]">{error}</span>
            </div>
          )}
          <label className="mb-1.5 block text-xs font-[550] text-ink-2" htmlFor="qm-password">
            Administrator password
          </label>
          <div className="relative">
            <input
              id="qm-password"
              type={showPassword ? "text" : "password"}
              autoComplete="current-password"
              autoFocus={typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(min-width: 1024px)").matches}
              value={password}
              onChange={(e: React.ChangeEvent<HTMLInputElement>) => setPassword(e.target.value)}
              className="qm-input !h-11 !pr-12"
              aria-invalid={Boolean(error)}
              aria-describedby={error ? "qm-login-error qm-password-hint" : "qm-password-hint"}
            />
            <button
              type="button"
              onClick={() => setShowPassword((v) => !v)}
              aria-label={showPassword ? "Hide password" : "Show password"}
              aria-pressed={showPassword}
              className="absolute right-0 top-0 grid h-11 w-11 cursor-pointer place-items-center rounded-[6px] text-muted hover:text-ink"
            >
              {showPassword ? <EyeOff className="h-4 w-4" aria-hidden /> : <Eye className="h-4 w-4" aria-hidden />}
            </button>
          </div>
          <p id="qm-password-hint" className="mt-1.5 text-xs text-muted">
            The same password as the gateway&apos;s <span className="qm-fig font-normal">root</span> account over SSH.
          </p>
          <button type="submit" disabled={submitting} className="qm-btn qm-btn-primary mt-5 !h-11 w-full">
            {submitting ? "Signing in…" : "Sign in"}
          </button>
        </form>

        <p className="qm-fig mt-10 text-2xs font-normal text-muted">CellCore{APP_VERSION ? ` ${APP_VERSION}` : ""}</p>
      </div>
    </main>
  );
}
