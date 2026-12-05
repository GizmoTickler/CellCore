import { useEffect, useState } from "react";
import { BrandMark } from "../components/brand";

/** Placeholder with the outline of the signed-in console, shown while its code and first data load. */
export function ShellSkeleton() {
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[15.5rem_1fr]" role="status" aria-label="Loading the console">
      <aside className="hidden lg:flex flex-col gap-3 border-r border-line p-4">
        <div className="flex items-center gap-2.5">
          <BrandMark />
          <span className="qm-display text-[1.05rem] font-semibold text-ink">CellCore</span>
        </div>
        <div className="mt-4 space-y-2">
          {[0, 1, 2, 3, 4].map((i) => (
            <div key={i} className="h-9 rounded-xl bg-line/60" />
          ))}
        </div>
      </aside>
      <main className="mx-auto w-full max-w-[1500px] space-y-4 p-4 sm:p-6">
        <div className="flex items-center gap-2.5 lg:hidden">
          <BrandMark />
          <span className="qm-display text-[1.05rem] font-semibold text-ink">CellCore</span>
        </div>
        <div className="h-9 w-52 rounded-xl bg-line/60" />
        <div className="h-56 rounded-[var(--qm-radius-card)] bg-line/50" />
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="h-36 rounded-[var(--qm-radius-card)] bg-line/50" />
          <div className="h-36 rounded-[var(--qm-radius-card)] bg-line/50" />
        </div>
      </main>
    </div>
  );
}

/** Placeholder with the outline of the sign-in page. */
export function LoginSkeleton() {
  return (
    <div className="min-h-screen flex items-center justify-center p-6" role="status" aria-label="Loading sign-in">
      <div className="w-full max-w-sm">
        <div className="flex items-center gap-2.5">
          <BrandMark />
          <span className="qm-display text-[1.15rem] font-semibold text-ink">CellCore</span>
        </div>
        <div className="mt-6 h-64 rounded-[var(--qm-radius-card)] bg-line/50" />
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
    <div className="min-h-screen flex items-center justify-center p-6">
      <div className="qm-card w-full max-w-md p-6 sm:p-7">
        <div className="flex items-center gap-3">
          <BrandMark />
          <span className="qm-display text-[1.15rem] font-semibold text-ink">CellCore</span>
        </div>
        <h1 className="qm-display mt-5 text-[1.6rem] font-semibold leading-tight text-ink">Can&apos;t reach the gateway</h1>
        <p className="mt-2 text-[14px] text-ink-2">
          It may be restarting, which takes about a minute, or this device is no longer on the gateway&apos;s network. Nothing you
          entered is lost.
        </p>
        <p className="mt-4 text-[13px] text-muted" role="status" aria-live="polite">
          Trying again in {left} s{attempt > 0 ? ` · attempt ${attempt + 1}` : ""}
        </p>
        <div className="mt-5 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={onRetry}
            className="qm-btn inline-flex h-10 items-center justify-center rounded-full bg-ember px-5 text-[13.5px] font-semibold text-on-ember cursor-pointer"
          >
            Try now
          </button>
        </div>
        <ul className="mt-5 space-y-1.5 text-[12.5px] text-muted list-disc pl-4">
          <li>Check that this device is connected to the gateway&apos;s LAN or Wi-Fi.</li>
          <li>After an update the address stays the same; the page continues on its own once the gateway answers.</li>
        </ul>
      </div>
    </div>
  );
}
