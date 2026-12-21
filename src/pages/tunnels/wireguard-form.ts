import type { WireGuardPeerView, WireGuardTunnelView } from "@/lib/api";

/**
 * The WireGuard form and the request it becomes. The gateway never returns a stored private or
 * preshared key, only `hasPrivateKey` / `hasPresharedKey`. On save (wireguard.rs `wg_upsert`):
 *  - `privateKey` left out keeps the stored key, or generates one for a new tunnel;
 *  - a peer without `presharedKey` keeps the stored one only if its public key is unchanged;
 *  - `presharedKey: ""` removes it;
 *  - `addresses` and `peers` always replace what is stored, so both are always sent in full.
 */
export type PskMode = "keep" | "set" | "none";

export interface PeerDraft {
  uid: number;
  /** Public key the gateway holds for this peer; null for a peer added in the form. */
  storedKey: string | null;
  storedPsk: boolean;
  publicKey: string;
  pskMode: PskMode;
  psk: string;
  endpoint: string;
  allowedIps: string;
  keepalive: string;
}

export interface TunnelDraft {
  id: string;
  name: string;
  /** Only sent for a new tunnel; an edit leaves the on/off state alone. */
  enabled: boolean;
  replaceKey: boolean;
  privateKey: string;
  addresses: string;
  mtu: string;
  listenPort: string;
  fwmark: string;
  routingMode: string;
  masquerade: boolean;
  peers: PeerDraft[];
}

export const MAX_PEERS = 32;
let nextUid = 1;

export function newPeer(): PeerDraft {
  return { uid: nextUid++, storedKey: null, storedPsk: false, publicKey: "", pskMode: "none", psk: "", endpoint: "", allowedIps: "", keepalive: "25" };
}

const peerDraft = (p: WireGuardPeerView): PeerDraft => ({
  uid: nextUid++,
  storedKey: p.publicKey,
  storedPsk: p.hasPresharedKey,
  publicKey: p.publicKey,
  pskMode: p.hasPresharedKey ? "keep" : "none",
  psk: "",
  endpoint: p.endpoint ?? "",
  allowedIps: p.allowedIps.join(", "),
  keepalive: String(p.persistentKeepalive),
});

export function draftOf(t: WireGuardTunnelView | null, freeId: string): TunnelDraft {
  return {
    id: t?.id ?? freeId,
    name: t?.name ?? "",
    enabled: t?.enabled ?? false,
    replaceKey: false,
    privateKey: "",
    addresses: t?.addresses.join(", ") ?? "",
    mtu: String(t?.mtu ?? 1420),
    listenPort: String(t?.listenPort ?? 0),
    fwmark: t?.fwmark ? `0x${t.fwmark.toString(16)}` : "0",
    routingMode: t?.routingMode ?? "split",
    masquerade: t?.masquerade ?? true,
    peers: t ? t.peers.map(peerDraft) : [newPeer()],
  };
}

export const listOf = (v: string) => v.split(/[\s,]+/).filter(Boolean);
const intOf = (v: string) => (/^\d+$/.test(v.trim()) ? Number(v.trim()) : NaN);
const markOf = (v: string) => (/^(0x[0-9a-f]+|\d+)$/i.test(v.trim()) ? Number(v.trim()) : NaN);
const inRange = (n: number, min: number, max: number) => n >= min && n <= max;
const isKey = (v: string) => /^[A-Za-z0-9+/]{43}=$/.test(v.trim());

const isIpv4 = (v: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) && v.split(".").every((o) => Number(o) <= 255);
const isIpv6 = (v: string) => v.includes(":") && /^[0-9a-f:.]+$/i.test(v);

function isCidr(v: string): boolean {
  const [ip, prefix, extra] = v.split("/");
  if (extra !== undefined || !/^\d{1,3}$/.test(prefix ?? "")) return false;
  return isIpv4(ip) ? Number(prefix) <= 32 : isIpv6(ip) && Number(prefix) <= 128;
}

function isEndpoint(v: string): boolean {
  const m = /^(?:\[([^\]]+)\]|([^:\s]+)):(\d{1,5})$/.exec(v);
  return !!m && inRange(Number(m[3]), 1, 65535) && (m[1] === undefined || isIpv6(m[1]));
}

const KEY_ERROR = "Enter a 44-character WireGuard key ending in =.";
const badCidr = (list: string[]) => list.find((v) => !isCidr(v));

export type DraftErrors = Record<string, string>;
export const ADVANCED_FIELDS = ["mtu", "listenPort", "fwmark"];

export function validateDraft(d: TunnelDraft, isNew: boolean): DraftErrors {
  const e: DraftErrors = {};
  const addresses = listOf(d.addresses);
  const badAddress = badCidr(addresses);
  if (addresses.length === 0) e.addresses = "Enter at least one address.";
  else if (badAddress) e.addresses = `${badAddress} is not an address with a prefix, such as 10.66.0.2/32.`;
  if ((d.replaceKey || (isNew && d.privateKey.trim())) && !isKey(d.privateKey)) e.privateKey = KEY_ERROR;
  if (!inRange(intOf(d.mtu), 1280, 9000)) e.mtu = "Enter 1280 to 9000.";
  if (!inRange(intOf(d.listenPort), 0, 65535)) e.listenPort = "Enter 0 to 65535.";
  if (!inRange(markOf(d.fwmark), 0, 0xffffffff)) e.fwmark = "Enter a number or a 0x value.";
  const seen = new Set<string>();
  for (const p of d.peers) {
    const at = (field: string) => `${p.uid}.${field}`;
    const key = p.publicKey.trim();
    if (!isKey(key)) e[at("publicKey")] = KEY_ERROR;
    else if (seen.has(key)) e[at("publicKey")] = "Another peer already uses this key.";
    seen.add(key);
    if (p.pskMode === "set" && !isKey(p.psk)) e[at("psk")] = KEY_ERROR;
    // The gateway matches a stored preshared key by public key; saving would drop it unnoticed.
    if (p.pskMode === "keep" && key !== p.storedKey) {
      e[at("pskMode")] = "The stored preshared key belongs to the previous public key. Replace it or remove it.";
    }
    if (p.endpoint.trim() && !isEndpoint(p.endpoint.trim())) e[at("endpoint")] = "Enter host:port, or [IPv6]:port.";
    const bad = badCidr(listOf(p.allowedIps));
    if (bad) e[at("allowedIps")] = `${bad} is not a network such as 10.66.0.0/24.`;
    if (!inRange(intOf(p.keepalive), 0, 65535)) e[at("keepalive")] = "Enter 0 to 65535.";
  }
  return e;
}

function peerBody(p: PeerDraft) {
  // An added peer says "no preshared key" outright: it may reuse the public key of a stored peer.
  const psk =
    p.pskMode === "set" ? { presharedKey: p.psk.trim() } : p.pskMode === "none" && (p.storedPsk || p.storedKey === null) ? { presharedKey: "" } : {};
  return {
    publicKey: p.publicKey.trim(),
    ...psk,
    endpoint: p.endpoint.trim(),
    allowedIps: listOf(p.allowedIps),
    persistentKeepalive: intOf(p.keepalive),
  };
}

export function requestOf(d: TunnelDraft, isNew: boolean): Record<string, unknown> {
  const key = isNew || d.replaceKey ? d.privateKey.trim() : "";
  return {
    id: d.id,
    name: d.name.trim() || d.id,
    ...(isNew ? { enabled: d.enabled } : {}),
    ...(key ? { privateKey: key } : {}),
    addresses: listOf(d.addresses),
    mtu: intOf(d.mtu),
    listenPort: intOf(d.listenPort),
    fwmark: markOf(d.fwmark),
    routingMode: d.routingMode,
    masquerade: d.masquerade,
    peers: d.peers.map(peerBody),
  };
}

/** The saved settings of a tunnel without its live counters: tells whether it changed meanwhile. */
export function configFingerprint(t: WireGuardTunnelView): string {
  return JSON.stringify([
    t.name, t.publicKey, t.addresses, t.mtu, t.listenPort, t.fwmark, t.routingMode, t.masquerade ?? true,
    t.peers.map((p) => [p.publicKey, p.hasPresharedKey, p.endpoint ?? null, p.allowedIps, p.persistentKeepalive]),
  ]);
}
