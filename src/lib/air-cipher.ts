/**
 * How to show the air cipher. The daemon raises `nullCipherAlert` only while connected: with the
 * radio idle or without service nothing is encrypted, so a null reading is neither good nor bad.
 */
export function airCipher(sec: { cipherName: string; nullCipherAlert: boolean } | null | undefined): {
  alert: boolean;
  label: string | null;
  tone: "neutral" | "good" | "bad";
} {
  if (!sec) return { alert: false, label: null, tone: "neutral" };
  if (sec.nullCipherAlert) return { alert: true, label: sec.cipherName, tone: "bad" };
  if (/^[NEG]EA0\b/i.test(sec.cipherName)) return { alert: false, label: "None (idle)", tone: "neutral" };
  return { alert: false, label: sec.cipherName, tone: "good" };
}
