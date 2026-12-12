/**
 * Pure-TypeScript ISO/IEC 18004 QR Code encoder (Byte mode, ECC L & M, versions 1–20)
 * emitting compact single-path SVG data with zero external dependencies.
 */

export type QrEccLevel = "L" | "M";

export interface QrMatrix {
  version: number;
  size: number;
  /** Row-major 0 (light) or 1 (dark) module bitmap of length `size * size`. */
  modules: Uint8Array;
}

export interface QrSvgData {
  version: number;
  size: number;
  quietZone: number;
  viewBox: string;
  path: string;
}

// ISO/IEC 18004 Table 9: [ecCodewordsPerBlock, numBlocks] for versions 1..=20.
const EC_TABLE: Record<QrEccLevel, ReadonlyArray<readonly [number, number]>> = {
  L: [
    [7, 1], [10, 1], [15, 1], [20, 1], [26, 1],
    [18, 2], [20, 2], [24, 2], [30, 2], [18, 4],
    [20, 4], [24, 4], [26, 4], [30, 4], [22, 6],
    [24, 6], [28, 6], [30, 6], [28, 7], [28, 8],
  ],
  M: [
    [10, 1], [16, 1], [26, 1], [18, 2], [24, 2],
    [16, 4], [18, 4], [22, 4], [22, 5], [26, 5],
    [30, 5], [22, 8], [22, 9], [24, 9], [24, 10],
    [28, 10], [28, 11], [26, 13], [26, 14], [26, 16],
  ],
};

// Format indicator bits: L = 01, M = 00.
const ECC_FORMAT_BITS: Record<QrEccLevel, number> = { L: 1, M: 0 };

function alignPositions(ver: number): number[] {
  if (ver <= 1) return [];
  const numAlign = Math.floor(ver / 7) + 2;
  const last = ver * 4 + 10;
  const step = Math.ceil((last - 6) / (numAlign - 1) / 2) * 2;
  const pos = [6];
  for (let i = numAlign - 2; i >= 0; i--) {
    pos.push(last - i * step);
  }
  return pos;
}

function rawDataModules(ver: number): number {
  const size = 17 + ver * 4;
  let bits = size * size - 192 - 2 * (size - 16) - 31;
  if (ver >= 7) bits -= 36;
  const n = alignPositions(ver).length;
  if (n > 0) bits -= (n * n - 3) * 25 - (n > 2 ? 2 * (n - 2) * 5 : 0);
  return bits;
}

function gfMul(a: number, b: number): number {
  let r = 0;
  for (let i = 7; i >= 0; i--) {
    r = (r << 1) ^ ((r >>> 7) * 0x11d);
    if ((b >>> i) & 1) r ^= a;
  }
  return r;
}

function rsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  let root = 1;
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
    root = gfMul(root, 2);
  }
  return poly;
}

function rsRemainder(data: Uint8Array, gen: Uint8Array): Uint8Array {
  const deg = gen.length - 1;
  const rem = new Uint8Array(deg);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[deg - 1] = 0;
    for (let j = 0; j < deg; j++) {
      rem[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return rem;
}

function bchFormat(eccBits: number, mask: number): number {
  const data = (eccBits << 3) | mask;
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if ((rem >>> (i + 10)) & 1) rem ^= 0x537 << i;
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersion(ver: number): number {
  let rem = ver << 12;
  for (let i = 5; i >= 0; i--) {
    if ((rem >>> (i + 12)) & 1) rem ^= 0x1f25 << i;
  }
  return (ver << 12) | rem;
}

function maskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function scorePenalty(modules: Uint8Array, size: number): number {
  let penalty = 0;
  // Rule 1: adjacent runs >= 5
  for (let i = 0; i < size; i++) {
    let runH = 1;
    let runV = 1;
    for (let j = 1; j < size; j++) {
      if (modules[i * size + j] === modules[i * size + j - 1]) {
        runH++;
        if (runH === 5) penalty += 3;
        else if (runH > 5) penalty += 1;
      } else runH = 1;
      if (modules[j * size + i] === modules[(j - 1) * size + i]) {
        runV++;
        if (runV === 5) penalty += 3;
        else if (runV > 5) penalty += 1;
      } else runV = 1;
    }
  }
  // Rule 2: 2x2 same-color blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = modules[r * size + c];
      if (v === modules[r * size + c + 1] && v === modules[(r + 1) * size + c] && v === modules[(r + 1) * size + c + 1]) {
        penalty += 3;
      }
    }
  }
  // Rule 4: dark/light balance
  let dark = 0;
  for (let i = 0; i < modules.length; i++) dark += modules[i];
  const pct = (dark * 100) / modules.length;
  penalty += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return penalty;
}

export function encodeQrMatrix(text: string, ecc: QrEccLevel = "M"): QrMatrix {
  const bytes = new TextEncoder().encode(text);
  const table = EC_TABLE[ecc];

  let version = 0;
  let dataCap = 0;
  let totalCw = 0;
  let ecPerBlock = 0;
  let numBlocks = 0;

  for (let v = 1; v <= table.length; v++) {
    const [ecLen, blocks] = table[v - 1];
    const total = Math.floor(rawDataModules(v) / 8);
    const cap = total - ecLen * blocks;
    const headerBits = 4 + (v < 10 ? 8 : 16);
    if (headerBits + bytes.length * 8 <= cap * 8) {
      version = v;
      dataCap = cap;
      totalCw = total;
      ecPerBlock = ecLen;
      numBlocks = blocks;
      break;
    }
  }
  if (version === 0) {
    throw new Error(`QR payload too large (${bytes.length} bytes) for ECC-${ecc} versions 1-20`);
  }

  // Pack Byte-mode bitstream into data codewords
  const data = new Uint8Array(dataCap);
  let bitPos = 0;
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      if ((val >>> i) & 1) data[bitPos >>> 3] |= 1 << (7 - (bitPos & 7));
      bitPos++;
    }
  };
  pushBits(0b0100, 4);
  pushBits(bytes.length, version < 10 ? 8 : 16);
  for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
  pushBits(0, Math.min(4, dataCap * 8 - bitPos));
  while (bitPos & 7) bitPos++;
  let padByte = 0xec;
  while ((bitPos >>> 3) < dataCap) {
    data[bitPos >>> 3] = padByte;
    bitPos += 8;
    padByte = padByte === 0xec ? 0x11 : 0xec;
  }

  // Split into RS blocks & interleave codewords
  const gen = rsGenerator(ecPerBlock);
  const shortLen = Math.floor(totalCw / numBlocks);
  const numLong = totalCw % numBlocks;
  const numShort = numBlocks - numLong;
  const shortData = shortLen - ecPerBlock;
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let b = 0; b < numBlocks; b++) {
    const len = b < numShort ? shortData : shortData + 1;
    const slice = data.subarray(offset, offset + len);
    offset += len;
    dataBlocks.push(slice);
    ecBlocks.push(rsRemainder(slice, gen));
  }

  const codewords = new Uint8Array(totalCw);
  let cwIdx = 0;
  for (let i = 0; i <= shortData; i++) {
    for (let b = 0; b < numBlocks; b++) {
      if (i < dataBlocks[b].length) codewords[cwIdx++] = dataBlocks[b][i];
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (let b = 0; b < numBlocks; b++) codewords[cwIdx++] = ecBlocks[b][i];
  }

  // Draw function patterns onto base matrix
  const size = 17 + version * 4;
  const base = new Uint8Array(size * size);
  const isFunc = new Uint8Array(size * size);
  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    base[r * size + c] = dark ? 1 : 0;
    isFunc[r * size + c] = 1;
  };

  // Timing patterns
  for (let i = 0; i < size; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }
  // 3 Finder patterns + separators
  const drawFinder = (tr: number, tc: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        setFunc(tr + dr, tc + dc, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Alignment patterns
  const align = alignPositions(version);
  for (let i = 0; i < align.length; i++) {
    for (let j = 0; j < align.length; j++) {
      const isCorner = (i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0);
      if (isCorner) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFunc(align[i] + dr, align[j] + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
        }
      }
    }
  }

  // Reserve format info + dark module + version info
  const drawFormat = (mat: Uint8Array, markFunc: boolean, fmt: number) => {
    const put = (r: number, c: number, bit: number) => {
      mat[r * size + c] = bit;
      if (markFunc) isFunc[r * size + c] = 1;
    };
    for (let i = 0; i <= 5; i++) put(8, i, (fmt >>> (14 - i)) & 1);
    put(8, 7, (fmt >>> 8) & 1);
    put(8, 8, (fmt >>> 7) & 1);
    put(7, 8, (fmt >>> 6) & 1);
    for (let i = 9; i < 15; i++) put(14 - i, 8, (fmt >>> (14 - i)) & 1);
    for (let i = 0; i < 8; i++) put(8, size - 1 - i, (fmt >>> i) & 1);
    for (let i = 8; i < 15; i++) put(size - 15 + i, 8, (fmt >>> i) & 1);
    put(size - 8, 8, 1);
  };
  drawFormat(base, true, 0);

  if (version >= 7) {
    const vBits = bchVersion(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vBits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  // Zig-zag data bit placement
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunc[r * size + c]) continue;
        const bit = bitIdx < totalBits ? (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1 : 0;
        base[r * size + c] = bit;
        bitIdx++;
      }
    }
  }

  // Pick lowest-penalty mask 0..=7
  let bestMask = 0;
  let bestScore = Infinity;
  let bestModules = base;
  for (let mask = 0; mask < 8; mask++) {
    const cand = new Uint8Array(base);
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r * size + c] && maskBit(mask, r, c)) {
          cand[r * size + c] ^= 1;
        }
      }
    }
    drawFormat(cand, false, bchFormat(ECC_FORMAT_BITS[ecc], mask));
    const score = scorePenalty(cand, size);
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
      bestModules = cand;
    }
  }
  void bestMask;
  return { version, size, modules: bestModules };
}

export function qrToSvgPath(text: string, ecc: QrEccLevel = "M", quietZone = 4): QrSvgData {
  const { version, size, modules } = encodeQrMatrix(text, ecc);
  const full = size + quietZone * 2;
  const parts: string[] = [];
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (!modules[r * size + c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < size && modules[r * size + c]) c++;
      const run = c - start;
      parts.push(`M${start + quietZone},${r + quietZone}h${run}v1h-${run}z`);
    }
  }
  return {
    version,
    size,
    quietZone,
    viewBox: `0 0 ${full} ${full}`,
    path: parts.join(""),
  };
}

export function qrToSvgString(text: string, opts: { ecc?: QrEccLevel; quietZone?: number } = {}): string {
  const { viewBox, path } = qrToSvgPath(text, opts.ecc ?? "M", opts.quietZone ?? 4);
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${viewBox}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#ffffff"/><path d="${path}" fill="#000000"/></svg>`;
}
