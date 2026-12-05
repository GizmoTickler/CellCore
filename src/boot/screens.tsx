import { useEffect, useState } from "react";
import { APP_VERSION, BrandMark } from "../components/brand";

const bar = (w: string, h = "h-3") => <div className={`qm-skel ${h} ${w}`} />;

/**
 * The console's own chrome with placeholder bars, shown while its code and first data load, so
 * the layout does not jump when the real shell replaces it. The bars do not animate.
 */
export function ShellSkeleton() {
  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[232px_minmax(0,1fr)] lg:grid-rows-[48px_1fr]" role="status" aria-label="Loading the console">
      <aside className="row-span-2 hidden flex-col border-r border-rule bg-rail lg:flex">
        <div className="flex h-12 items-center gap-2.5 border-b border-rule px-4">
          <BrandMark />
          <span className="text-[14px] font-[650] tracking-[-0.01em] text-ink">CellCore</span>
          {APP_VERSION && <span className="qm-fig ml-auto text-2xs font-normal text-muted">{APP_VERSION}</span>}
        </div>
        <div className="space-y-4 px-4 py-5">
          {["w-16", "w-20", "w-20", "w-24", "w-16", "w-14"].map((w, i) => (
            <div key={i}>{bar(w)}</div>
          ))}
        </div>
      </aside>
      <header className="flex h-[52px] items-center gap-2 border-b border-rule px-4 lg:h-12 lg:px-8">
        <BrandMark className="h-5 w-5 text-accent lg:hidden" />
        {bar("w-24")}
        <div className="ml-auto">{bar("w-40")}</div>
      </header>
      <main className="px-4 pt-5 lg:px-8 lg:pt-6">
        <div className="grid max-w-[1160px] gap-8 lg:grid-cols-[7fr_5fr]">
          <div className="space-y-4">
            {bar("w-12", "h-2.5")}
            {bar("w-44", "h-9")}
            {bar("w-full max-w-md")}
            <div className="grid grid-cols-2 gap-4 pt-3 sm:grid-cols-3">
              {[0, 1, 2, 3, 4, 5].map((i) => (
                <div key={i} className="space-y-2">
                  {bar("w-14", "h-2.5")}
                  {bar("w-24")}
                </div>
              ))}
            </div>
          </div>
          <div className="space-y-4">
            {bar("w-14", "h-2.5")}
            {bar("w-48", "h-14")}
            {bar("w-full", "h-2")}
          </div>
        </div>
      </main>
    </div>
  );
}

/** Placeholder with the outline of the sign-in page. */
export function LoginSkeleton() {
  return (
    <div className="flex min-h-dvh justify-center px-5 pt-12 lg:items-center lg:pt-0" role="status" aria-label="Loading sign-in">
      <div className="w-full max-w-[400px] lg:-mt-16">
        <div className="flex items-center gap-2.5">
          <BrandMark className="h-7 w-7 text-accent" />
          <span className="text-lg font-semibold tracking-[-0.02em] text-ink">CellCore</span>
        </div>
        <div className="mt-8 space-y-3">
          {bar("w-40")}
          {bar("w-full", "h-11")}
          {bar("w-full", "h-11")}
        </div>
      </div>
    </div>
  );
}

const RETRY_STEPS_S = [2, 3, 5, 8, 10];

/**
 * Shown when the gateway does not answer at all (restarting, powered off, or this device left its
 * network). It keeps retrying on its own and says when the next attempt happens; the service
 * worker serves the cached shell so this screen appears instead of the browser's error page.
 */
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
    <main className="flex min-h-dvh justify-center px-5 pt-12 lg:items-center lg:pt-0">
      <div className="w-full max-w-[400px] lg:-mt-16">
        <div className="flex items-center gap-2.5">
          <BrandMark className="h-7 w-7 text-accent" />
          <span className="text-lg font-semibold tracking-[-0.02em] text-ink">CellCore</span>
        </div>
        <h1 className="mt-8 flex items-center gap-2.5 text-lg font-semibold tracking-[-0.02em] text-ink">
          <span className="qm-dot" data-tone="bad" aria-hidden />
          Can&apos;t reach the gateway
        </h1>
        <p className="mt-2 text-ink-2">
          It may be restarting, which takes about a minute, or this device is no longer on the gateway&apos;s network. Nothing you entered is lost.
        </p>
        <div className="mt-5 flex items-center gap-3 border-y border-rule py-3">
          <p className="min-w-0 flex-1 text-muted" role="status" aria-live="polite">
            Trying again in <span className="qm-fig text-ink">{left} s</span>
            {attempt > 0 ? ` · attempt ${attempt + 1}` : ""}
          </p>
          <button type="button" onClick={onRetry} className="qm-btn qm-btn-primary">
            Try now
          </button>
        </div>
        <ul className="mt-4 list-disc space-y-1.5 pl-4 text-xs text-muted">
          <li>Check that this device is connected to the gateway&apos;s LAN or Wi-Fi.</li>
          <li>After an update the address stays the same; the page continues on its own once the gateway answers.</li>
        </ul>
      </div>
    </main>
  );
}
