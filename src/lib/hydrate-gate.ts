/**
 * Serialises bootstrap requests without letting a speculative one swallow a real one.
 *
 * At boot a speculative request runs in parallel with the session check. It may fail for reasons
 * that say nothing about the session (5xx while services start, a timeout, a network blip), and
 * it deliberately leaves the store un-hydrated when it does. A real (non-speculative) call that
 * arrives meanwhile therefore must not be dropped: it waits for the speculative attempt and, if
 * that did not hydrate, runs its own request. Callers of the same kind share one request.
 *
 * `run` resolves true when the store was hydrated from the response. Pure: no DOM, no store.
 */
export function createHydrateGate(run: (speculative: boolean) => Promise<boolean>): (speculative?: boolean) => Promise<void> {
  let inFlight: { speculative: boolean; done: Promise<boolean> } | null = null;
  return async (speculative = false) => {
    while (inFlight) {
      const current = inFlight;
      const ok = await current.done;
      // Good enough for this caller: it hydrated, or it was a real attempt, or this caller is
      // itself only speculative.
      if (ok || speculative || !current.speculative) return;
    }
    const mine = {
      speculative,
      done: run(speculative).catch((err) => {
        if (!speculative) console.warn("[hydrate-gate] bootstrap run rejected", err);
        return false;
      }),
    };
    inFlight = mine;
    try {
      await mine.done;
    } finally {
      if (inFlight === mine) inFlight = null;
    }
  };
}
