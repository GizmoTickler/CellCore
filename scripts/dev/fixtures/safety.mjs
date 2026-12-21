/**
 * Safety nets (docs/SAFETY.md, docs/TLS.md): keep-or-revert trials, safe mode and the first-run
 * marker. Unlike the other fixtures these keep a little state, so keep, revert, exit safe mode and
 * finishing the guide behave like the daemon: the state lives in the mock server and is reset each
 * time a document is loaded with mock parameters (every screenshot starts from its scenario).
 *
 * Scenarios:
 *   trial          a band change on trial, counting down (the bar on every view)
 *   trial-retry    the window ran out and the modem refused the revert twice; the daemon retries
 *   trial-refused  like trial, but Revert now answers 502 (the modem refuses; the daemon keeps trying)
 *   safe-mode      the daemon started in safe mode after 4 abnormal exits in 10 minutes
 *   setup          a fresh install: setupRequired until the guide is finished or skipped
 *   rsa-cert       the served certificate has an RSA key; root's password hash is MD5
 */
export const SAFETY_SCENARIOS = ["trial", "trial-retry", "trial-refused", "safe-mode", "setup", "rsa-cert"];

const sec = (ctx) => Math.floor(ctx.now / 1000);

const PREVIOUS = { lteBands: ["2", "4", "12", "66", "71"], nsaNr5gBands: ["41", "71"], nr5gBands: ["25", "41", "71"], modePref: "AUTO", nr5gDisableMode: 0 };
const APPLIED = { lteBands: ["2", "66"], nsaNr5gBands: ["41"], nr5gBands: ["41"], modePref: "AUTO", nr5gDisableMode: 0 };

export function createSafetyState() {
  return { scenario: null, pending: null, last: null, setupRequired: null, safeMode: null };
}

function trial(ctx, { what = ["bands"], windowSecs = 90, elapsed = 18, attempts = 0, lastError = "" } = {}) {
  const now = sec(ctx);
  const startedAt = now - elapsed;
  return {
    id: "9f3c1a2b7d4e",
    what,
    windowSecs,
    startedAt,
    deadlineAt: startedAt + windowSecs,
    radio: { previous: PREVIOUS, applied: APPLIED, partial: false },
    cellLock: null,
    attempts,
    lastError,
  };
}

/** Sets the state up for `ctx.scenario` the first time it is seen after a reset. */
function prime(st, ctx) {
  if (st.scenario === ctx.scenario) return;
  st.scenario = ctx.scenario;
  st.pending =
    ctx.scenario === "trial" || ctx.scenario === "trial-refused"
      ? trial(ctx)
      : ctx.scenario === "trial-retry"
        ? { ...trial(ctx, { elapsed: 150, attempts: 2, lastError: "AT+QNWPREFCFG timed out after 10 s" }), deadlineAt: sec(ctx) + 14 }
        : null;
  st.last = ctx.scenario === "empty" ? null : { id: "51aa07c3e2f0", outcome: "confirmed", reason: "confirm", at: sec(ctx) - 26 * 3600, detail: "kept bands" };
  st.setupRequired = ctx.scenario === "setup";
  st.safeMode = { active: ctx.scenario === "safe-mode", abnormalExits: ctx.scenario === "safe-mode" ? 4 : 0, threshold: 4, windowSecs: 600, heldForUpgrade: false };
}

export function resetSafety(st) {
  Object.assign(st, createSafetyState());
}

function pendingJson(p, ctx) {
  if (!p) return null;
  return { ...p, remainingSecs: Math.max(0, p.deadlineAt - sec(ctx)) };
}

function status(st, ctx) {
  // A window that ran out in the mock reverts, as the daemon would (unless the scenario retries).
  if (st.pending && st.pending.attempts === 0 && st.pending.deadlineAt <= sec(ctx)) {
    st.last = { id: st.pending.id, outcome: "reverted", reason: "timeout", at: sec(ctx), detail: `restored the previous ${st.pending.what.join(", ")}` };
    st.pending = null;
  }
  return { pendingRevert: pendingJson(st.pending, ctx), lastRevert: st.last, defaultConfirmSecs: 90 };
}

/** Fields the bootstrap gains. */
export function safetyBootstrap(st, ctx) {
  prime(st, ctx);
  return { pendingRevert: status(st, ctx).pendingRevert, setupRequired: st.setupRequired, safeMode: st.safeMode };
}

/** Fields a signed-in auth/status gains. */
export function safetyAuth(st, ctx) {
  prime(st, ctx);
  return { setupRequired: st.setupRequired, safeMode: st.safeMode.active };
}

/** The initial WebSocket burst: the trial, while one is pending. */
export function safetyFrames(st, ctx, tick) {
  prime(st, ctx);
  if (tick !== 0 || !st.pending) return [];
  return [{ channel: "radio_revert", ...status(st, ctx) }];
}

/** Events the scenarios add to the timeline. */
export function safetyEvents(ctx) {
  const s = sec(ctx);
  const out = [];
  if (ctx.scenario === "empty") return out;
  out.push({
    id: 390,
    ts: s - 27 * 3600,
    type: "radio_reverted",
    severity: "warning",
    title: "Radio change not kept: restored the previous bands",
    detail: { what: ["bands"], reason: "timeout", outcome: "reverted", detail: "restored the previous bands", windowSecs: 90 },
  });
  if (ctx.scenario === "safe-mode") {
    out.push({ id: 402, ts: s - 140, type: "safe_mode", severity: "critical", title: "Daemon started in safe mode", detail: { active: true, abnormalExits: 4, threshold: 4, windowSecs: 600, heldForUpgrade: false } });
  }
  return out;
}

const hasWindow = (body, url) => Boolean(body?.commitConfirm || body?.confirmSeconds || url?.searchParams?.get("commitConfirm") || url?.searchParams?.get("confirmSeconds"));

/** A radio change: on trial when it asks for a window, refused with 409 when another trial runs and it does not. */
function radioChange(st, ctx, what) {
  prime(st, ctx);
  const windowed = hasWindow(ctx.body, ctx.url);
  if (!windowed && st.pending) {
    return { __status: 409, status: "error", error: "A radio change is waiting to be kept or reverted. Confirm or cancel it first (POST /api/v1/cellular/revert/confirm or /cancel)" };
  }
  if (windowed) {
    const secs = Number(ctx.body?.confirmSeconds ?? ctx.url?.searchParams?.get("confirmSeconds")) || 90;
    if (st.pending) {
      // Joins the trial: the countdown restarts, the revert target stays the first starting point.
      st.pending = { ...st.pending, what: [...new Set([...st.pending.what, ...what])], windowSecs: secs, deadlineAt: sec(ctx) + secs };
    } else {
      st.pending = { ...trial(ctx, { what, windowSecs: secs, elapsed: 0 }), id: Math.random().toString(16).slice(2, 14) };
    }
  }
  return { status: "success", applied: what, pendingRevert: pendingJson(st.pending, ctx) };
}

export function safetyRoutes(st) {
  return {
    "/api/v1/cellular/revert": (ctx) => {
      prime(st, ctx);
      return status(st, ctx);
    },
    "POST /api/v1/cellular/revert/confirm": (ctx) => {
      prime(st, ctx);
      const p = status(st, ctx).pendingRevert;
      if (!p) return { status: "success", confirmed: false, ...status(st, ctx) };
      st.last = { id: p.id, outcome: "confirmed", reason: "confirm", at: sec(ctx), detail: `kept ${p.what.join(", ")}` };
      st.pending = null;
      return { status: "success", confirmed: true, ...status(st, ctx) };
    },
    "POST /api/v1/cellular/revert/cancel": (ctx) => {
      prime(st, ctx);
      const p = status(st, ctx).pendingRevert;
      if (p && (ctx.scenario === "trial-refused" || ctx.scenario === "trial-retry")) {
        st.pending = { ...st.pending, attempts: st.pending.attempts + 1, lastError: "modem answered ERROR to AT+QNWPREFCFG", deadlineAt: sec(ctx) + 20 };
        return { __status: 502, status: "error", reverted: false, error: "The previous setting could not be restored yet; the daemon keeps trying", ...status(st, ctx) };
      }
      if (p) {
        st.last = { id: p.id, outcome: "reverted", reason: "cancel", at: sec(ctx), detail: `restored the previous ${p.what.join(", ")}` };
        st.pending = null;
      }
      return { status: "success", reverted: Boolean(p), ...status(st, ctx) };
    },
    "POST /api/v1/cellular/bands": (ctx) => radioChange(st, ctx, ctx.body?.modePref ? ["bands", "mode"] : ["bands"]),
    "POST /api/v1/cellular/mode": (ctx) => radioChange(st, ctx, ["mode"]),
    "POST /api/v1/cellular/cell-lock": (ctx) => (ctx.body?.rat ? radioChange(st, ctx, ["cellLock"]) : { status: "success" }),
    "DELETE /api/v1/cellular/cell-lock": (ctx) => radioChange(st, ctx, ["cellLock"]),
    "POST /api/v1/cellular/tuning": (ctx) => {
      const { sarBackoffLockZero, radioCycle, confirmSeconds, commitConfirm, ...fields } = ctx.body ?? {};
      const windowed = Boolean(confirmSeconds || commitConfirm);
      if (windowed && sarBackoffLockZero) return { __status: 400, status: "error", error: "sarBackoffLockZero cannot be applied on trial. Send it on its own, without confirmSeconds / commitConfirm" };
      prime(st, ctx);
      // Tuning trials stand alone: they do not join one that is pending.
      if (st.pending) return { __status: 409, status: "error", error: "Another radio change is waiting to be kept or reverted. Confirm or cancel it first" };
      const applied = [...Object.keys(fields), ...(sarBackoffLockZero ? ["sarBackoffLockZero"] : [])];
      if (applied.length === 0) return { __status: 400, status: "error", error: "No radio tuning fields specified" };
      if (!windowed) return { status: "ok", applied, note: "Some RF/CA/MIMO/SIM changes take effect after a radio cycle (AT+CFUN=0/1) or reboot." };
      const { pendingRevert } = radioChange(st, ctx, ["tuning"]);
      return { status: "ok", applied, unverified: [], radioCycled: radioCycle !== false, pendingRevert, note: null };
    },
    "/api/v1/system/safe-mode": (ctx) => {
      prime(st, ctx);
      return st.safeMode;
    },
    "POST /api/v1/system/safe-mode/exit": (ctx) => {
      prime(st, ctx);
      if (!st.safeMode.active) return { __status: 409, status: "error", error: "Not in safe mode" };
      st.safeMode = { ...st.safeMode, active: false, abnormalExits: 0 };
      return { status: "restarting", restartSecs: 8 };
    },
    "POST /api/v1/system/setup/complete": (ctx) => {
      prime(st, ctx);
      st.setupRequired = false;
      return { status: "success", setupRequired: false };
    },
    "DELETE /api/v1/system/setup/complete": (ctx) => {
      prime(st, ctx);
      st.setupRequired = true;
      return { status: "success", setupRequired: true };
    },
  };
}
