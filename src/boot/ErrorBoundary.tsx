import React from "react";
import { BrandMark } from "../components/brand";
import { isChunkLoadError, reloadIfNewBuild } from "../lib/chunk-reload.ts";

interface Props {
  children: React.ReactNode;
  /** "page" fills the viewport (root boundary); "view" sits inside the app shell. */
  scope?: "page" | "view";
  /** Changing this value clears a caught error (the route, for the per-view boundary). */
  resetKey?: string;
}

interface State {
  error: Error | null;
  copied: boolean;
}

/**
 * Catches render and lazy-import failures. A code chunk that failed to load reloads the page once
 * if the gateway confirms it now serves a new build; otherwise (the gateway is unreachable) and
 * for any other error it shows what failed, with a reload and a way to copy the details. Without this a render error unmounts the whole console.
 */
export class ErrorBoundary extends React.Component<Props, State> {
  state: State = { error: null, copied: false };

  static getDerivedStateFromError(error: unknown): Partial<State> {
    return { error: error instanceof Error ? error : new Error(String(error)) };
  }

  componentDidCatch(error: unknown) {
    if (isChunkLoadError(error)) void reloadIfNewBuild();
  }

  componentDidUpdate(prev: Props) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) {
      this.setState({ error: null, copied: false });
    }
  }

  private details(): string {
    const e = this.state.error;
    return [`CellCore ${typeof __APP_VERSION__ !== "undefined" ? __APP_VERSION__ : ""}`, window.location.href, navigator.userAgent, e?.stack ?? e?.message ?? ""].join("\n");
  }

  private copy = async () => {
    try {
      await navigator.clipboard.writeText(this.details());
      this.setState({ copied: true });
    } catch {
      // Clipboard is unavailable over plain HTTP; the details stay selectable on screen.
    }
  };

  render() {
    const { error, copied } = this.state;
    if (!error) return this.props.children;
    const stale = isChunkLoadError(error);
    const page = this.props.scope !== "view";
    return (
      <div role="alert" className={page ? "min-h-screen flex items-center justify-center p-6" : "py-10 flex justify-center"}>
        <div className="qm-card w-full max-w-md p-6">
          <div className="flex items-center gap-3">
            <BrandMark />
            <h1 className="qm-display text-[1.3rem] font-semibold text-ink">
              {stale ? "Part of the console did not load" : page ? "The console hit a problem" : "This view hit a problem"}
            </h1>
          </div>
          <p className="mt-3 text-[13.5px] text-ink-2">
            {stale
              ? "The gateway did not answer, or it was updated while this tab was open. Nothing was changed on the gateway. Reload once it is reachable again."
              : "Something in the page failed to render. The gateway itself is not affected. Reloading usually clears it."}
          </p>
          <div className="mt-5 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="qm-btn inline-flex h-10 items-center justify-center rounded-full bg-ember px-5 text-[13.5px] font-semibold text-on-ember cursor-pointer"
            >
              Reload
            </button>
            {!page && (
              <a
                href="#/"
                className="qm-btn inline-flex h-10 items-center justify-center rounded-full border border-line bg-raised px-5 text-[13.5px] font-semibold text-ink"
              >
                Go to Status
              </a>
            )}
            <button
              type="button"
              onClick={this.copy}
              className="qm-btn inline-flex h-10 items-center justify-center rounded-full border border-line bg-raised px-5 text-[13.5px] font-semibold text-ink cursor-pointer"
            >
              {copied ? "Copied" : "Copy details"}
            </button>
          </div>
          <details className="mt-4 text-[12px] text-muted">
            <summary className="cursor-pointer font-semibold">Technical details</summary>
            <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-xl bg-sunk p-3 font-mono text-[11.5px] text-ink-2 select-text">
              {error.stack ?? error.message}
            </pre>
          </details>
        </div>
      </div>
    );
  }
}
