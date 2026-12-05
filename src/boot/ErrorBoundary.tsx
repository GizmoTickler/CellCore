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
      <div role="alert" className={page ? "flex min-h-dvh justify-center px-5 pt-12 lg:items-center lg:pt-0" : "flex justify-start py-8"}>
        <div className={page ? "w-full max-w-[480px] lg:-mt-16" : "w-full max-w-[560px]"}>
          {page && (
            <div className="mb-8 flex items-center gap-2.5">
              <BrandMark className="h-7 w-7 text-accent" />
              <span className="text-lg font-semibold tracking-[-0.02em] text-ink">CellCore</span>
            </div>
          )}
          <h1 className="flex items-center gap-2.5 text-lg font-semibold tracking-[-0.02em] text-ink">
            <span className="qm-dot" data-tone="bad" aria-hidden />
            {stale ? "Part of the console did not load" : page ? "The console hit a problem" : "This view hit a problem"}
          </h1>
          <p className="mt-2 text-ink-2">
            {stale
              ? "The gateway did not answer, or it was updated while this tab was open. Nothing was changed on the gateway. Reload once it is reachable again."
              : "Something in the page failed to render. The gateway itself is not affected. Reloading usually clears it."}
          </p>
          <div className="mt-5 flex flex-wrap gap-2">
            <button type="button" onClick={() => window.location.reload()} className="qm-btn qm-btn-primary">
              Reload
            </button>
            {!page && (
              <a href="#/" className="qm-btn">
                Go to Status
              </a>
            )}
            <button type="button" onClick={this.copy} className="qm-btn">
              {copied ? "Copied" : "Copy details"}
            </button>
          </div>
          <details className="mt-5 border-t border-rule pt-3 text-xs text-muted">
            <summary className="cursor-pointer font-[550]">Technical details</summary>
            <pre className="qm-fig mt-2 max-h-48 select-text overflow-auto whitespace-pre-wrap break-words rounded-[6px] bg-fill p-3 text-2xs font-normal text-ink-2">
              {error.stack ?? error.message}
            </pre>
          </details>
        </div>
      </div>
    );
  }
}
