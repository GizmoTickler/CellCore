import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_CONFIRM_SECS,
  endedTrial,
  formatCountdown,
  outcomeText,
  parseLast,
  parsePending,
  parseStatus,
  radioChangeError,
  secondsLeft,
  trialDeadlineMs,
  trialPhase,
  trialSubject,
  withTrial,
  withTrialQuery,
  keepBody,
  keepRefusedLinkDown,
  linkDownKeepText,
  keepRefusedReverting,
  phaseWaits,
  waitingText,
  unverifiedText,
  tuningTrialSplit,
  withTuningTrial,
  TUNING_TRIAL_NOT_COVERED,
} from "../radio-trial.ts";
import { mergeSafeMode, readSafeMode, readSetupRequired, safeModeReason, setupCompleteBody, shouldOpenSetup } from "../setup-state.ts";
import { eabProblems, isRsaKey, normalizeKeyType } from "../acme-form.ts";

// The example from docs/SAFETY.md.
const PENDING = {
  id: "9f3c1a2b7d4e",
  what: ["bands"],
  windowSecs: 90,
  remainingSecs: 90,
  startedAt: 1796400000,
  deadlineAt: 1796400090,
  radio: {
    previous: { lteBands: ["2", "4", "66"], nsaNr5gBands: ["41"], nr5gBands: ["41", "71"], modePref: "AUTO", nr5gDisableMode: 0 },
    applied: { lteBands: ["66"], nsaNr5gBands: ["41"], nr5gBands: ["41", "71"], modePref: "AUTO", nr5gDisableMode: 0 },
    partial: false,
  },
  cellLock: null,
  attempts: 0,
  lastError: "",
};

test("revert: a daemon pendingRevert parses; null, junk and id-less values do not", () => {
  const p = parsePending(PENDING);
  assert.equal(p.id, "9f3c1a2b7d4e");
  assert.deepEqual(p.what, ["bands"]);
  assert.equal(p.remainingSecs, 90);
  assert.equal(p.attempts, 0);
  assert.equal(p.radio.previous.lteBands.length, 3);
  assert.equal(parsePending(null), null);
  assert.equal(parsePending(undefined), null);
  assert.equal(parsePending("x"), null);
  assert.equal(parsePending({ ...PENDING, id: "" }), null);
  // no clock at all: no countdown to show
  assert.equal(parsePending({ id: "a", what: ["bands"] }), null);
  // a missing remainingSecs falls back to the deadline
  assert.equal(parsePending({ ...PENDING, remainingSecs: undefined }).remainingSecs, null);
  assert.equal(parsePending({ ...PENDING, attempts: -3 }).attempts, 0);
});

test("revert: status payloads only touch the fields they carry", () => {
  assert.deepEqual(parseStatus({ channel: "rf_snapshot" }), {});
  assert.deepEqual(parseStatus(null), {});
  const s = parseStatus({ channel: "radio_revert", pendingRevert: null, lastRevert: { id: "a", outcome: "reverted", reason: "timeout", at: 5, detail: "" }, defaultConfirmSecs: 90 });
  assert.equal(s.pendingRevert, null);
  assert.equal(s.lastRevert.outcome, "reverted");
  assert.equal(s.defaultConfirmSecs, 90);
  assert.ok(!("lastRevert" in parseStatus({ pendingRevert: PENDING })));
  // an outcome the console does not know is dropped, not guessed
  assert.equal(parseLast({ id: "a", outcome: "exploded" }), null);
  assert.equal(parseLast({ id: "a", outcome: "failed", reason: "timeout" }).outcome, "failed");
});

test("revert: the countdown runs from the moment the answer arrived, not from the gateway clock", () => {
  const p = parsePending({ ...PENDING, deadlineAt: 1 }); // a gateway with no wall clock yet
  const received = 1_000_000;
  const deadline = trialDeadlineMs(p, received);
  assert.equal(deadline, received + 90_000);
  assert.equal(secondsLeft(deadline, received), 90);
  assert.equal(secondsLeft(deadline, received + 500), 90); // rounds up: never shows 0 early
  assert.equal(secondsLeft(deadline, received + 1_000), 89);
  assert.equal(secondsLeft(deadline, received + 90_000), 0);
  assert.equal(secondsLeft(deadline, received + 600_000), 0);
  // without remainingSecs, the absolute deadline is used
  const q = parsePending({ ...PENDING, remainingSecs: undefined });
  assert.equal(trialDeadlineMs(q, received), PENDING.deadlineAt * 1000);
});

test("revert: phases (counting, due, retrying after the modem refused)", () => {
  const p = parsePending(PENDING);
  assert.equal(trialPhase(p, 42), "counting");
  assert.equal(trialPhase(p, 0), "due");
  const retry = parsePending({ ...PENDING, attempts: 2, lastError: "modem busy", remainingSecs: 20 });
  assert.equal(trialPhase(retry, 20), "retrying");
  assert.equal(trialPhase(retry, 0), "retrying");
});

test("revert: countdown and subject wording", () => {
  assert.equal(formatCountdown(102), "1:42");
  assert.equal(formatCountdown(5), "0:05");
  assert.equal(formatCountdown(0), "0:00");
  assert.equal(formatCountdown(-4), "0:00");
  assert.equal(formatCountdown(600), "10:00");
  assert.equal(trialSubject(["bands"]), "band settings");
  assert.equal(trialSubject(["bands", "mode"]), "band and network mode settings");
  assert.equal(trialSubject(["mode"]), "network mode");
  assert.equal(trialSubject(["cellLock"]), "cell lock");
  assert.equal(trialSubject(["bands", "cellLock"]), "band settings and cell lock");
  assert.equal(trialSubject([]), "radio settings");
});

test("revert: an outcome is announced only for the trial this console was showing", () => {
  const last = { id: "9f3c1a2b7d4e", outcome: "reverted", reason: "timeout", at: 1, detail: "" };
  assert.deepEqual(endedTrial("9f3c1a2b7d4e", { pendingRevert: null, lastRevert: last }), last);
  // nothing was pending here
  assert.equal(endedTrial(null, { pendingRevert: null, lastRevert: last }), null);
  // still pending (a countdown restart after a second change joins the same trial)
  assert.equal(endedTrial("9f3c1a2b7d4e", { pendingRevert: parsePending(PENDING), lastRevert: last }), null);
  // a payload that says nothing about the trial (bootstrap without lastRevert) announces nothing
  assert.equal(endedTrial("9f3c1a2b7d4e", { lastRevert: last }), null);
  assert.equal(endedTrial("9f3c1a2b7d4e", { pendingRevert: null }), null);
  // the record is about another trial
  assert.equal(endedTrial("other", { pendingRevert: null, lastRevert: last }), null);
});

test("revert: outcome wording", () => {
  const base = { id: "a", at: 1, detail: "" };
  assert.equal(outcomeText({ ...base, outcome: "confirmed", reason: "confirm" }).tone, "good");
  assert.match(outcomeText({ ...base, outcome: "reverted", reason: "timeout" }, "band settings").detail, /not kept in time.*band settings/);
  assert.equal(outcomeText({ ...base, outcome: "reverted", reason: "cancel" }).title, "Reverted");
  assert.match(outcomeText({ ...base, outcome: "superseded", reason: "timeout" }).detail, /changed again/);
  assert.equal(outcomeText({ ...base, outcome: "failed", reason: "timeout" }).tone, "bad");
});

test("revert: radio changes ask the daemon for a window", () => {
  assert.deepEqual(withTrial({ lteBands: ["66"] }), { lteBands: ["66"], commitConfirm: true });
  assert.deepEqual(withTrial({ rat: "lte" }, 120), { rat: "lte", confirmSeconds: 120 });
  assert.equal(withTrialQuery("/api/v1/cellular/cell-lock?rat=lte"), "/api/v1/cellular/cell-lock?rat=lte&commitConfirm=true");
  assert.equal(withTrialQuery("/api/v1/cellular/cell-lock", 30), "/api/v1/cellular/cell-lock?confirmSeconds=30");
  assert.equal(DEFAULT_CONFIRM_SECS, 90);
});

test("revert: 409 and 502 from a radio change are told apart from a failover refusal", () => {
  assert.equal(radioChangeError(409, "A radio change is waiting", { status: "error" }).kind, "trial-pending");
  assert.equal(radioChangeError(409, "failover", { code: "failover_active" }).kind, "other");
  const modem = radioChangeError(502, "The current bands and mode could not be read", {});
  assert.equal(modem.kind, "modem");
  assert.match(modem.detail, /could not be read/);
  assert.equal(radioChangeError(400, "bad band", {}).detail, "bad band");
});

test("revert: Keep while the link is down is refused once, then sent with force", () => {
  assert.equal(keepRefusedLinkDown(409, { code: "link_down", reason: "no serving cell" }), "no serving cell");
  assert.equal(keepRefusedLinkDown(409, { code: "link_down" }), "link down");
  assert.equal(keepRefusedLinkDown(409, { code: "failover_active" }), null);
  assert.equal(keepRefusedLinkDown(502, { code: "link_down" }), null);
  assert.equal(keepRefusedLinkDown(409, undefined), null);
  assert.deepEqual(JSON.parse(keepBody(false)), {});
  assert.deepEqual(JSON.parse(keepBody(true)), { force: true });
  assert.match(linkDownKeepText("no data session", "bands"), /link is down \(no data session\)\. Keeping these bands would keep it down/);
});

test("revert: MBN and tuning trials parse with their stage; an unknown stage reads as the window", () => {
  const mbn = parsePending({
    ...PENDING,
    what: ["mbn"],
    stage: "restarting",
    mbn: { previous: { autoSel: false, selected: "A", activated: "A" }, applied: { autoSel: false, selected: "B", activated: "A" }, partial: false },
  });
  assert.equal(mbn.stage, "restarting");
  assert.equal(mbn.mbn.previous.activated, "A");
  assert.equal(trialSubject(mbn.what), "carrier configuration");
  assert.equal(trialPhase(mbn, 90), "restarting");
  const tuning = parsePending({ ...PENDING, what: ["tuning"], stage: "settling", radioCycle: true, unverified: ["nrBandPrio", 3], verifyNote: "" });
  assert.equal(tuning.radioCycle, true);
  assert.deepEqual(tuning.unverified, ["nrBandPrio"]);
  assert.equal(trialSubject(tuning.what), "radio tuning settings");
  assert.equal(trialPhase(tuning, 90), "settling");
  assert.equal(trialPhase({ ...tuning, stage: "reverting", attempts: 2 }, 0), "reverting", "reverting wins over retrying");
  const old = parsePending({ ...PENDING, stage: "bogus" });
  assert.equal(old.stage, "window");
  assert.equal(old.mbn, null);
  assert.deepEqual(old.unverified, []);
  assert.equal(trialPhase(old, 10), "counting");
});

test("revert: waiting phases say what they wait for and never count down to a revert", () => {
  assert.equal(phaseWaits("restarting"), true);
  assert.equal(phaseWaits("settling"), true);
  assert.equal(phaseWaits("reverting"), true);
  assert.equal(phaseWaits("counting"), false);
  assert.equal(phaseWaits("retrying"), false);
  assert.match(waitingText("restarting", "carrier configuration", 240).title, /Restarting the modem/);
  assert.match(waitingText("restarting", "carrier configuration", 240).detail, /4:00/);
  assert.match(waitingText("settling", "radio tuning settings", 65).detail, /1:05/);
  assert.match(waitingText("reverting", "carrier configuration", 30).title, /Restoring the previous carrier configuration/);
});

test("revert: unverified settings are named, the daemon's note wins", () => {
  const p = parsePending({ ...PENDING, unverified: ["ratAcqOrder", "nrBandPrio"] });
  assert.equal(unverifiedText(p), "Not verified: ratAcqOrder, nrBandPrio. A revert puts these back too.");
  assert.equal(unverifiedText({ ...p, verifyNote: "the modem loaded A instead of B" }), "The modem loaded A instead of B. A revert puts these back too.");
  assert.equal(unverifiedText(parsePending(PENDING)), "");
});

test("revert: a tuning patch splits into what a trial covers; the SIM slot and SAR override are not", () => {
  assert.deepEqual(TUNING_TRIAL_NOT_COVERED, ["simSlot", "sarBackoffLockZero"]);
  assert.deepEqual(tuningTrialSplit(["ratAcqOrder", "simSlot"]), { onTrial: ["ratAcqOrder"], notCovered: ["simSlot"] });
  assert.deepEqual(tuningTrialSplit(["nrBandPrio"], ["nrBandPrio"]), { onTrial: [], notCovered: ["nrBandPrio"] }, "the daemon's list wins");
  assert.deepEqual(withTuningTrial({ ratAcqOrder: "NR5G" }), { ratAcqOrder: "NR5G", commitConfirm: true, radioCycle: true });
  assert.equal(withTuningTrial({}, false).radioCycle, false);
});

test("revert: Keep while the previous setting is being restored is told apart", () => {
  assert.equal(keepRefusedReverting(409, { code: "reverting" }), true);
  assert.equal(keepRefusedReverting(409, { code: "link_down" }), false);
  assert.equal(keepRefusedReverting(200, { code: "reverting" }), false);
  assert.equal(keepRefusedLinkDown(409, { code: "reverting" }), null);
  const failed = outcomeText({ id: "x", outcome: "reverted", reason: "restartFailed", detail: "", at: 0 }, "carrier configuration");
  assert.equal(failed.title, "Not applied");
  assert.match(failed.detail, /could not be restarted/);
});

test("setup: the gateway's marker decides, once per page load, after the console is live", () => {
  assert.equal(readSetupRequired({ setupRequired: true }), true);
  assert.equal(readSetupRequired({ setupRequired: false }), false);
  assert.equal(readSetupRequired({ authenticated: true }), null);
  assert.equal(readSetupRequired(null), null);
  const base = { required: true, ready: true, open: false, handled: false };
  assert.equal(shouldOpenSetup(base), true);
  assert.equal(shouldOpenSetup({ ...base, required: false }), false);
  // an older daemon without the marker never pushes the guide
  assert.equal(shouldOpenSetup({ ...base, required: null }), false);
  assert.equal(shouldOpenSetup({ ...base, ready: false }), false);
  assert.equal(shouldOpenSetup({ ...base, open: true }), false);
  // closed once (skipped): not reopened on this page load even if recording it failed
  assert.equal(shouldOpenSetup({ ...base, handled: true }), false);
  assert.equal(setupCompleteBody(true), "{}");
  assert.deepEqual(JSON.parse(setupCompleteBody(false)), { skipped: true });
});

test("safe mode: bootstrap object, auth/status boolean, and the banner sentence", () => {
  const boot = readSafeMode({ safeMode: { active: true, abnormalExits: 4, threshold: 4, windowSecs: 600, heldForUpgrade: false } });
  assert.equal(boot.active, true);
  assert.equal(boot.abnormalExits, 4);
  assert.equal(readSafeMode({ safeMode: false }).active, false);
  assert.equal(readSafeMode({}), undefined);
  // a bare boolean keeps the counts already known; silence keeps everything
  assert.equal(mergeSafeMode(boot, readSafeMode({ safeMode: true })).abnormalExits, 4);
  assert.equal(mergeSafeMode(boot, undefined), boot);
  assert.equal(mergeSafeMode(boot, readSafeMode({ safeMode: false })).active, false);
  assert.match(safeModeReason(boot), /4 times in 10 min\./);
});

test("certificates: P-384 default, EAB required for Google and ZeroSSL, RSA flagged", () => {
  assert.equal(normalizeKeyType(undefined), "p384");
  assert.equal(normalizeKeyType("p256"), "p256");
  assert.equal(normalizeKeyType("rsa"), "p384");
  assert.deepEqual(eabProblems("letsencrypt", "", "", false), {});
  assert.deepEqual(Object.keys(eabProblems("google", "", "", false)).sort(), ["hmac", "kid"]);
  assert.deepEqual(eabProblems("google", "kid-1", "", true), {});
  assert.deepEqual(Object.keys(eabProblems("zerossl", "kid-1", "", false)), ["hmac"]);
  // the daemon's verdict for the saved issuer wins (a custom CA that demands EAB)
  assert.deepEqual(Object.keys(eabProblems("custom", "", "", false, true)).sort(), ["hmac", "kid"]);
  assert.equal(isRsaKey("RSA-2048"), true);
  assert.equal(isRsaKey("ECDSA P-384"), false);
  assert.equal(isRsaKey(undefined), false);
});
