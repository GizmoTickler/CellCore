import type {
  MpdnRule,
  TrafficInterfaceStats,
  WwanBearerInfo,
} from "../../types/cellcore";
import { cleanAtLines, splitCsvFields, toInt, unquote } from "./at.ts";

export interface QmapLanIpInfo {
  poolStart: string;
  poolEnd: string;
  gatewayIp: string;
  netmask: string;
  raw: string;
}

function ipv4ToU32(ip: string): number | null {
  const octets = ip.split(".");
  if (octets.length !== 4 || !octets.every((o) => /^\d+$/.test(o) && Number(o) <= 255)) return null;
  return (
    ((Number(octets[0]) << 24) |
      (Number(octets[1]) << 16) |
      (Number(octets[2]) << 8) |
      Number(octets[3])) >>>
    0
  );
}

function inferLanNetmask(poolStart: string, poolEnd: string, gatewayIp: string): string {
  const nums = [poolStart, poolEnd, gatewayIp].map(ipv4ToU32).filter((v): v is number => v != null);
  if (nums.length < 2) return "";
  const minIp = Math.min(...nums);
  const maxIp = Math.max(...nums);
  const xor = (minIp ^ maxIp) >>> 0;
  const hostBits = xor === 0 ? 8 : Math.max(2, 32 - Math.clz32(xor));
  const prefix = 32 - hostBits;
  const maskInt = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const maskStr = [
    (maskInt >>> 24) & 255,
    (maskInt >>> 16) & 255,
    (maskInt >>> 8) & 255,
    maskInt & 255,
  ].join(".");
  return `${maskStr} (/${prefix})`;
}

export function parseQmapLanIp(resp: string): QmapLanIpInfo | null {
  for (const line of cleanAtLines(resp)) {
    if (!line.includes("LANIP")) continue;
    const f = splitCsvFields(line.replace(/^\+QMAP:\s*/, ""));
    const ips = f.slice(1).map((x) => unquote(x)).filter(Boolean);
    if (ips.length >= 4) {
      return {
        poolStart: ips[0],
        poolEnd: ips[1],
        gatewayIp: ips[2],
        netmask: ips[3],
        raw: ips.join(", "),
      };
    }
    if (ips.length === 3) {
      return {
        poolStart: ips[0],
        poolEnd: ips[1],
        gatewayIp: ips[2],
        netmask: inferLanNetmask(ips[0], ips[1], ips[2]),
        raw: ips.join(", "),
      };
    }
    if (ips.length > 0) {
      return {
        poolStart: ips[0] ?? "",
        poolEnd: ips[1] ?? "",
        gatewayIp: ips[0] ?? "",
        netmask: "",
        raw: ips.join(", "),
      };
    }
  }
  return null;
}

function formatIpv6Rfc5952(hextets: number[]): string {
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (hextets[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return hextets.map((h) => h.toString(16)).join(":");
  }

  const left = hextets
    .slice(0, bestStart)
    .map((h) => h.toString(16))
    .join(":");
  const right = hextets
    .slice(bestStart + bestLen)
    .map((h) => h.toString(16))
    .join(":");
  return `${left}::${right}`;
}

export function decode3gppAddress(raw: string | undefined): { address: string; prefixLength: number | null } {
  const s = unquote(raw);
  if (!s) return { address: "", prefixLength: null };

  if (s.includes(":")) {
    const [addr, plen] = s.split("/");
    return {
      address: addr.trim(),
      prefixLength: plen != null && /^\d+$/.test(plen) ? Number(plen) : null,
    };
  }

  const parts = s.split(".");
  if (!parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255)) {
    return { address: s, prefixLength: null };
  }

  const octets = parts.map(Number);

  if (octets.length === 4) {
    return { address: octets.join("."), prefixLength: null };
  }

  if (octets.length === 8) {
    const maskBytes = octets.slice(4, 8);
    let prefix = 0;
    for (const b of maskBytes) {
      let tmp = b;
      for (let bit = 7; bit >= 0; bit--) {
        if ((tmp >> bit) & 1) prefix++;
        else break;
      }
    }
    return { address: octets.slice(0, 4).join("."), prefixLength: prefix || null };
  }

  if (octets.length === 16 || octets.length === 32) {
    const addrBytes = octets.slice(0, 16);
    const hextets: number[] = [];
    for (let i = 0; i < 16; i += 2) {
      hextets.push((addrBytes[i] << 8) | addrBytes[i + 1]);
    }
    let prefixLength: number | null = null;
    if (octets.length === 32) {
      let bits = 0;
      for (const b of octets.slice(16, 32)) {
        for (let bit = 7; bit >= 0; bit--) {
          if ((b >> bit) & 1) bits++;
          else break;
        }
      }
      prefixLength = bits || null;
    }
    return { address: formatIpv6Rfc5952(hextets), prefixLength };
  }

  return { address: s, prefixLength: null };
}

export function parseActiveWwan(
  qmapWwanResp: string,
  cgcontrdpResp: string
): WwanBearerInfo[] {
  const byCid = new Map<number, WwanBearerInfo>();

  for (const line of cleanAtLines(cgcontrdpResp)) {
    if (!line.startsWith("+CGCONTRDP:")) continue;
    const f = splitCsvFields(line.replace(/^\+CGCONTRDP:\s*/, ""));
    const cid = toInt(f[0]) ?? 1;
    const apn = unquote(f[2]);
    const localDecoded = decode3gppAddress(f[3]);
    const gwDecoded = decode3gppAddress(f[4]);
    const dns1Decoded = decode3gppAddress(f[5]);
    const dns2Decoded = decode3gppAddress(f[6]);

    const existing: WwanBearerInfo = byCid.get(cid) ?? {
      iface: "rmnet_data1",
      cid,
      ipType: "IPV4V6",
      status: "CONNECTED",
      apn,
    };

    const targetIsV6 = localDecoded.address.includes(":");
    if (targetIsV6) {
      existing.ipv6 = localDecoded.address;
      existing.ipv6PrefixLength = localDecoded.prefixLength;
      if (gwDecoded.address) existing.ipv6Gateway = gwDecoded.address;
      if (dns1Decoded.address) existing.ipv6Dns1 = dns1Decoded.address;
      if (dns2Decoded.address) existing.ipv6Dns2 = dns2Decoded.address;
    } else if (localDecoded.address) {
      existing.ipv4 = localDecoded.address;
      if (gwDecoded.address) existing.ipv4Gateway = gwDecoded.address;
      if (dns1Decoded.address) existing.ipv4Dns1 = dns1Decoded.address;
      if (dns2Decoded.address) existing.ipv4Dns2 = dns2Decoded.address;
    }

    if (!existing.apn && apn) existing.apn = apn;
    byCid.set(cid, existing);
  }

  for (const line of cleanAtLines(qmapWwanResp)) {
    if (!line.startsWith("+QMAP:")) continue;
    const f = splitCsvFields(line.replace(/^\+QMAP:\s*/, ""));
    if (unquote(f[0]).toUpperCase() !== "WWAN") continue;
    const stateNum = toInt(f[1]);
    const cid = toInt(f[2]) ?? 1;
    const ipTypeRaw = unquote(f[3]).toUpperCase();
    const addrRaw = unquote(f[4]);
    const ifaceRaw = unquote(f[5]);
    const statusText = stateNum === 1 ? "CONNECTED" : "DISCONNECTED";

    const existing = byCid.get(cid) ?? {
      iface: ifaceRaw || "rmnet_data1",
      cid,
      ipType: (ipTypeRaw === "IPV4" || ipTypeRaw === "IPV6" ? ipTypeRaw : "IPV4V6") as WwanBearerInfo["ipType"],
      status: statusText,
      apn: "",
    };

    if (ifaceRaw && ifaceRaw.startsWith("rmnet")) existing.iface = ifaceRaw;
    if (stateNum === 1) existing.status = "CONNECTED";
    if (ipTypeRaw === "IPV4" && addrRaw && addrRaw !== "0.0.0.0") existing.ipv4 = addrRaw;
    if (ipTypeRaw === "IPV6" && addrRaw && addrRaw !== "::") existing.ipv6 = addrRaw;

    byCid.set(cid, existing);
  }

  return Array.from(byCid.values());
}

export function pickActiveRmnetInterfaces(list: TrafficInterfaceStats[]): {
  primary: TrafficInterfaceStats | null;
  lan: TrafficInterfaceStats | null;
} {
  const allRmnets = list.filter((i) => i.name.startsWith("rmnet"));
  // Prefer actual L3 bearer interfaces (rmnet_data*) over the raw Qualcomm QMAP parent mux (rmnet_ipa0).
  const dataRmnets = allRmnets.filter((i) => i.name.startsWith("rmnet_data"));
  const rmnets = dataRmnets.length > 0 ? dataRmnets : allRmnets;
  const lan = list.find((i) => i.name === "eth0") ?? list.find((i) => i.name.startsWith("eth")) ?? null;

  if (rmnets.length === 0) return { primary: null, lan };

  const primary =
    rmnets.find(
      (i) =>
        i.state.toLowerCase() === "up" &&
        ((i.rx?.bps ?? 0) > 0 ||
          (i.tx?.bps ?? 0) > 0 ||
          (i.rx?.bytesTotal ?? i.rx?.bytes_total ?? 0) > 0)
    ) ??
    rmnets.find((i) => i.state.toLowerCase() === "up") ??
    [...rmnets].sort(
      (a, b) =>
        (b.rx?.bytesTotal ?? b.rx?.bytes_total ?? 0) -
        (a.rx?.bytesTotal ?? a.rx?.bytes_total ?? 0)
    )[0] ??
    rmnets[0];

  return { primary, lan };
}

export function parseMpdnRules(resp: string): MpdnRule[] {
  const rules: MpdnRule[] = [];
  for (const line of cleanAtLines(resp)) {
    if (!line.includes("MPDN_rule") && !line.includes("MPDN_RULE")) continue;
    const f = splitCsvFields(line.replace(/^\+QMAP:\s*/, ""));
    const slot = toInt(f[1]);
    const apnSlot = toInt(f[2]);
    const vlanId = toInt(f[3]);
    const mode = unquote(f[4]);
    const macCandidate = unquote(f[6] ?? f[5]);
    const mac = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(macCandidate) ? macCandidate : "";
    if (slot != null && apnSlot != null) {
      rules.push({ slot, apnSlot, vlanId: vlanId ?? 0, mode: mode || "0", mac, raw: line });
    }
  }
  return rules;
}
