/**
 * First-run guide bookkeeping. The gateway has no "setup required" flag yet, so completion is
 * remembered per browser; when the daemon reports `setupRequired` in its settings the guide opens
 * by itself, and this local state only suppresses the reminder afterwards.
 */
const DONE_KEY = "qm-setup-done";
const DISMISSED_KEY = "qm-setup-dismissed";

function read(key: string): boolean {
  try {
    return localStorage.getItem(key) === "1";
  } catch {
    // No storage (private mode): do not nag on every visit.
    return true;
  }
}

function write(key: string) {
  try {
    localStorage.setItem(key, "1");
  } catch {
    // ignore
  }
}

export const setupDone = () => read(DONE_KEY);
export const setupDismissed = () => read(DISMISSED_KEY);
export const markSetupDone = () => write(DONE_KEY);
export const markSetupDismissed = () => write(DISMISSED_KEY);

/** Password rules shown in the guide and in Security; the daemon enforces its own as well. */
export function passwordProblems(next: string, confirm: string, current: string): string[] {
  const out: string[] = [];
  if (next.length < 8) out.push("Use at least 8 characters.");
  if (next && confirm && next !== confirm) out.push("The two entries do not match.");
  if (next && current && next === current) out.push("The new password is the same as the current one.");
  return out;
}
