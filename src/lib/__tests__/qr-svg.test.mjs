import test from "node:test";
import assert from "node:assert/strict";
import { encodeQrMatrix, qrToSvgPath, qrToSvgString } from "../qr-svg.ts";

test("qr-svg: version 1-M encodes short payload with valid finder & timing patterns", () => {
  const qr = encodeQrMatrix("HELLO CELLCORE", "M");
  assert.equal(qr.version, 1);
  assert.equal(qr.size, 21);
  assert.equal(qr.modules.length, 21 * 21);
  const at = (r, c) => qr.modules[r * qr.size + c];
  // Top-left 7x7 finder outer border is dark, inner 5x5 ring is light, 3x3 center is dark
  assert.equal(at(0, 0), 1);
  assert.equal(at(0, 6), 1);
  assert.equal(at(1, 1), 0);
  assert.equal(at(3, 3), 1);
  assert.equal(at(7, 0), 0); // separator
  // Top-right & bottom-left finder centers
  assert.equal(at(3, qr.size - 4), 1);
  assert.equal(at(qr.size - 4, 3), 1);
  // Dark module at (4*v + 9, 8) = (13, 8)
  assert.equal(at(13, 8), 1);
  // Timing pattern alternates on row 6
  assert.equal(at(6, 8), 1);
  assert.equal(at(6, 9), 0);
  assert.equal(at(6, 10), 1);
});

test("qr-svg: encodes TOTP otpauth URI and WireGuard client .conf into crisp SVG paths", () => {
  const totpUri = "otpauth://totp/CellCore:root@cellcore-gw?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=CellCore&algorithm=SHA1&digits=6&period=30";
  const totpSvg = qrToSvgPath(totpUri, "M", 4);
  assert.ok(totpSvg.version >= 6 && totpSvg.version <= 9, `unexpected version ${totpSvg.version}`);
  assert.equal(totpSvg.viewBox, `0 0 ${totpSvg.size + 8} ${totpSvg.size + 8}`);
  assert.ok(totpSvg.path.startsWith("M"));

  const wgConf = [
    "[Interface]",
    "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "Address = 10.66.0.2/32, fd66::2/128",
    "DNS = 1.1.1.1",
    "",
    "[Peer]",
    "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    "AllowedIPs = 0.0.0.0/0, ::/0",
    "Endpoint = vpn.example.com:51820",
    "PersistentKeepalive = 25",
  ].join("\n");
  const wgSvg = qrToSvgString(wgConf, { ecc: "L" });
  assert.ok(wgSvg.includes("<svg "));
  assert.ok(wgSvg.includes('fill="#ffffff"'));
  assert.ok(wgSvg.includes('fill="#000000"'));
});

test("qr-svg: rejects oversized payload cleanly", () => {
  assert.throws(() => encodeQrMatrix("x".repeat(2000), "M"), /too large/i);
});
