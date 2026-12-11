import { useEffect, useState } from "react";
import { APP_VERSION, BrandMark } from "@/components/brand";

const bar = (w: string, h = "h-3") => <div className={`rounded-lg bg-fill ${h} ${w}`} />;

export function ShellSkeleton() {
  return (
    <div className="min-h-dvh bg-paper px-3 pt-3 sm:px-4" role="status" aria-label="Loading CellCore">
      <div className="og-card mx-auto flex h-12 max-w-[1600px] items-center justify-between px-4">
        <div className="flex items-center gap-2">
          <BrandMark className="h-5 w-5" />
          <span className="text-xs font-semibold text-ink">CellCore {APP_VERSION ? `v${APP_VERSION}` : "v4.1"}</span>
        </div>
        <div className="hidden gap-2 md:flex">
          {["w-20", "w-20", "w-24", "w-24", "w-24", "w-20"].map((w, i) => (
            <div key={i}>{bar(w, "h-6")}</div>
          ))}
        </div>
        {bar("w-24", "h-6")}
      </div>
      <div className="mx-auto mt-4 grid max-w-[1600px] grid-cols-1 gap-4 xl:grid-cols-[minmax(0,68fr)_minmax(310px,32fr)]">
        <div className="og-card space-y-4 p-5">
          {bar("w-48", "h-5")}
          {bar("w-full", "h-44")}
        </div>
        <div className="og-card space-y-3 p-5">
          {bar("w-36", "h-5")}
          {bar("w-full", "h-24")}
          {bar("w-full", "h-12")}
        </div>
      </div>
    </div>
  );
}

export function LoginSkeleton() {
  return (
    <div className="flex min-h-dvh items-center justify-center bg-paper px-4" role="status" aria-label="Loading sign-in">
      <div className="og-card w-full max-w-[420px] space-y-4 p-6">
        <div className="flex items-center gap-2.5">
          <BrandMark className="h-7 w-7 text-accent" />
          <span className="text-lg font-semibold text-ink">CellCore</span>
        </div>
        {bar("w-44")}
        {bar("w-full", "h-11")}
        {bar("w-full", "h-11")}
      </div>
    </div>
  );
}

const RETRY_STEPS_S = [2, 3, 5, 8, 10];

export function GatewayUnreachable({ attempt, onRetry }: { attempt: number; onRetry: () => void }) {
  const wait = RETRY_STEPS_S[Math.min(attempt, RETRY_STEPS_S.length - 1)];
  const [left, setLeft] = useState(wait);

  useEffect(() => {
    setLeft(wait);
    const started = Date.now();
    const id = window.setInterval(() => {
      const remaining = wait - Math.floor((Date.now() - started) / 1000);
      if (remaining <= 0) {
        window.clearInterval(id);
        onRetry();
      } else {
        setLeft(remaining);
      }
    }, 250);
    return () => window.clearInterval(id);
  }, [attempt, wait, onRetry]);

  return (
    <main className="flex min-h-dvh items-center justify-center bg-paper px-4 py-10">
      <div className="og-card w-full max-w-[440px] p-6">
        <div className="flex items-center gap-2.5">
          <BrandMark className="h-7 w-7 text-accent" />
          <span className="text-lg font-semibold text-ink">CellCore</span>
        </div>
        <h1 className="mt-6 flex items-center gap-2 text-base font-semibold text-ink">
          <span className="h-2.5 w-2.5 rounded-full bg-bad" aria-hidden />
          Can&apos;t reach the gateway
        </h1>
        <p className="mt-2 text-xs leading-relaxed text-ink-2">
          It may be restarting (about a minute), or this device left the gateway&apos;s network. Nothing you entered is lost.
        </p>
        <div className="mt-5 flex items-center justify-between gap-3 border-y border-rule py-3 text-xs">
          <p className="text-muted" role="status" aria-live="polite">
            Retrying in <span className="tabular font-mono text-ink">{left}s</span>
            {attempt > 0 ? ` · attempt ${attempt + 1}` : ""}
          </p>
          <button type="button" onClick={onRetry} className="og-btn og-btn-primary og-btn-sm">
            Try now
          </button>
        </div>
      </div>
    </main>
  );
}
