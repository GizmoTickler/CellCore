/**
 * Certificate settings checks that run before anything reaches the gateway (docs/TLS.md). Pure
 * helpers, unit-tested with `node --test`.
 */

export type CertKeyType = "p384" | "p256";

/** P-384 is what the gateway issues by default; older configurations without a key type read as P-384. */
export function normalizeKeyType(v: unknown): CertKeyType {
  return v === "p256" ? "p256" : "p384";
}

/** Issuers whose ACME directory refuses an account without External Account Binding. */
const EAB_REQUIRED = new Set(["google", "google_staging", "zerossl"]);

export function issuerRequiresEab(issuer: string): boolean {
  return EAB_REQUIRED.has(issuer);
}

/**
 * What is missing before a certificate can be requested from `issuer`, per field. The daemon
 * refuses the same request before contacting the authority; saying so here saves a round trip.
 * A stored HMAC key counts (the API never returns it, only `hasEabHmacKey`).
 */
export function eabProblems(issuer: string, kid: string, hmac: string, hasStoredHmac: boolean, serverRequiresEab?: boolean): { kid?: string; hmac?: string } {
  const required = serverRequiresEab ?? issuerRequiresEab(issuer);
  if (!required) return {};
  const out: { kid?: string; hmac?: string } = {};
  if (!kid.trim()) out.kid = "Required by this authority.";
  if (!hmac.trim() && !hasStoredHmac) out.hmac = "Required by this authority.";
  return out;
}

/** True for a key label such as "RSA-2048": slow to sign on the modem's CPU. */
export function isRsaKey(label: string | null | undefined): boolean {
  return /^rsa/i.test((label ?? "").trim());
}
