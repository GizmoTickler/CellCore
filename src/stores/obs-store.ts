import { create } from "zustand";
import { getAssurance, getAssuranceIncidents, getAssuranceRouter, getEvents, getFailover } from "@/lib/api";
import { nextAssuranceRefreshMs } from "@/lib/link-verdict";
import type {
  AssuranceIncident,
  AssuranceIncidentsResponse,
  AssuranceResponse,
  AssuranceRouterResponse,
  AssuranceTransition,
  EventsResponse,
  FailoverStatus,
  ObsEvent,
} from "../types/obs";

/** Recent events kept client-side for the Now card and live pushes. */
const RECENT_CAP = 50;
const TRANSITIONS_CAP = 64;
const LOAD_DEDUP_MS = 1_500;

let loadInFlight: Promise<void> | null = null;
let assuranceInFlight: Promise<void> | null = null;
let lastLoadedAt = 0;
let assurancePollTimer: number | null = null;
let assurancePolling = false;

function clearAssurancePollTimer() {
  if (assurancePollTimer != null) {
    window.clearTimeout(assurancePollTimer);
    assurancePollTimer = null;
  }
}

function scheduleNextAssurancePoll(get: () => ObsState) {
  clearAssurancePollTimer();
  if (!assurancePolling || typeof window === "undefined") return;
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
  const delay = nextAssuranceRefreshMs(get().assurance);
  assurancePollTimer = window.setTimeout(() => {
    assurancePollTimer = null;
    if (!assurancePolling) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    void get()
      .refreshAssurance()
      .finally(() => scheduleNextAssurancePoll(get));
  }, delay);
}

interface PendingConfirm {
  label: string;
  resolve: (ok: boolean) => void;
}

interface ObsState {
  failover: FailoverStatus | null;
  recent: ObsEvent[];
  /** Bumped on every pushed event so open views can refetch. */
  eventSeq: number;
  pendingConfirm: PendingConfirm | null;
  assurance: AssuranceResponse | null;
  assuranceReceivedAt: number | null;
  incidents: AssuranceIncident[];
  transitions: AssuranceTransition[];
  incidentsEpoch: string | null;
  incidentsCursor: number;
  incidentsReceivedAt: number | null;
  lostSummaries: number;
  lostTransitions: number;
  routerAssurance: AssuranceRouterResponse | null;
  routerReceivedAt: number | null;
  setFailover: (f: FailoverStatus | null) => void;
  pushEvent: (e: ObsEvent) => void;
  load: () => Promise<void>;
  refreshAssurance: () => Promise<void>;
  startAssurancePolling: () => void;
  stopAssurancePolling: () => void;
  /** Ask the user to confirm a disruptive action while carrying failover traffic. */
  requestConfirm: (label: string) => Promise<boolean>;
  resolveConfirm: (ok: boolean) => void;
}

function mergeIncidentsPage(
  s: ObsState,
  page: AssuranceIncidentsResponse,
  now: number
): Partial<ObsState> {
  const epochChanged = s.incidentsEpoch != null && s.incidentsEpoch !== page.epoch;
  const reset = page.reset || epochChanged;
  const baseTransitions = reset ? [] : s.transitions;
  const knownCursors = new Set(baseTransitions.map((t) => t.cursor));
  const mergedTransitions = [
    ...baseTransitions,
    ...page.transitions.filter((t) => !knownCursors.has(t.cursor)),
  ]
    .sort((a, b) => b.cursor - a.cursor)
    .slice(0, TRANSITIONS_CAP);

  return {
    incidents: page.incidents,
    transitions: mergedTransitions,
    incidentsEpoch: page.epoch,
    incidentsCursor: page.cursor,
    incidentsReceivedAt: now,
    lostSummaries: page.lostSummaries,
    lostTransitions: page.lostTransitions,
  };
}

export const useObsStore = create<ObsState>((set, get) => ({
  failover: null,
  recent: [],
  eventSeq: 0,
  pendingConfirm: null,
  assurance: null,
  assuranceReceivedAt: null,
  incidents: [],
  transitions: [],
  incidentsEpoch: null,
  incidentsCursor: 0,
  incidentsReceivedAt: null,
  lostSummaries: 0,
  lostTransitions: 0,
  routerAssurance: null,
  routerReceivedAt: null,

  setFailover: (failover) => set({ failover }),

  pushEvent: (e) =>
    set((s) => {
      if (s.recent.some((x) => x.id === e.id)) return s;
      return { recent: [e, ...s.recent].slice(0, RECENT_CAP), eventSeq: s.eventSeq + 1 };
    }),

  refreshAssurance: () => {
    if (assuranceInFlight) return assuranceInFlight;
    assuranceInFlight = (async () => {
      const reqStart = Date.now();
      const prev = get();
      const incOpts =
        prev.incidentsEpoch && prev.incidentsCursor > 0
          ? { after: prev.incidentsCursor, epoch: prev.incidentsEpoch }
          : undefined;
      const [assRes, incRes, routerRes] = await Promise.allSettled([
        getAssurance(),
        getAssuranceIncidents(incOpts),
        getAssuranceRouter(),
      ]);
      const now = Date.now();
      set((s) => {
        const patch: Partial<ObsState> = {};
        if (assRes.status === "fulfilled") {
          patch.assurance = assRes.value;
          patch.assuranceReceivedAt = assRes.value ? reqStart : null;
        } else {
          // Older daemon without /api/v1/assurance -> explicit v6 fallback (limited evidence)
          patch.assurance = null;
          patch.assuranceReceivedAt = null;
        }
        if (incRes.status === "fulfilled" && incRes.value) {
          Object.assign(patch, mergeIncidentsPage(s, incRes.value, now));
        }
        if (routerRes.status === "fulfilled") {
          patch.routerAssurance = routerRes.value;
          patch.routerReceivedAt = routerRes.value ? reqStart : null;
        } else {
          patch.routerAssurance = null;
          patch.routerReceivedAt = null;
        }
        return patch;
      });
    })().finally(() => {
      assuranceInFlight = null;
    });
    return assuranceInFlight;
  },

  startAssurancePolling: () => {
    assurancePolling = true;
    scheduleNextAssurancePoll(get);
  },

  stopAssurancePolling: () => {
    assurancePolling = false;
    clearAssurancePollTimer();
  },

  load: () => {
    if (loadInFlight) return loadInFlight;
    if (lastLoadedAt > 0 && Date.now() - lastLoadedAt < LOAD_DEDUP_MS) {
      if (assurancePolling) scheduleNextAssurancePoll(get);
      return Promise.resolve();
    }
    loadInFlight = (async () => {
      try {
        const [f, ev] = await Promise.all([
          getFailover<FailoverStatus>(),
          getEvents<EventsResponse>(`?limit=${RECENT_CAP}`),
        ]);
        lastLoadedAt = Date.now();
        set({ failover: f, recent: Array.isArray(ev.events) ? ev.events : [] });
      } catch (err) {
        // older daemon or transient error: badges simply stay hidden
        console.warn("[obs] failed to load failover/events", err);
      }
      await get().refreshAssurance();
      if (assurancePolling) scheduleNextAssurancePoll(get);
    })().finally(() => {
      loadInFlight = null;
    });
    return loadInFlight;
  },

  requestConfirm: (label) => {
    const prev = get().pendingConfirm;
    if (prev) prev.resolve(false);
    return new Promise<boolean>((resolve) => set({ pendingConfirm: { label, resolve } }));
  },

  resolveConfirm: (ok) => {
    const p = get().pendingConfirm;
    set({ pendingConfirm: null });
    p?.resolve(ok);
  },
}));
