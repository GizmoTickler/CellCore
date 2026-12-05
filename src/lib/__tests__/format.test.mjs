import test from "node:test";
import assert from "node:assert/strict";
import {
  NO_DATA,
  bitrateParts,
  formatBinaryBytes,
  formatBitrate,
  formatBytes,
  formatDuration,
  formatMbps,
  formatTemp,
  gbToBytes,
  quotaBytesToGbField,
  withUnit,
} from "../format.ts";

test("bit rates use three significant figures and SI units", () => {
  assert.equal(formatBitrate(842_000_000), "842 Mbps");
  assert.equal(formatBitrate(84_240_000), "84.2 Mbps");
  assert.equal(formatBitrate(8_424_000), "8.42 Mbps");
  assert.equal(formatBitrate(512_300), "512 kbps");
  assert.equal(formatBitrate(1_250_000_000), "1.25 Gbps");
  assert.equal(formatBitrate(999_900), "1 Mbps");
  assert.equal(formatBitrate(640), "640 bps");
});

test("a real idle link prints zero; a missing reading prints the no-data marker", () => {
  assert.equal(formatBitrate(0), "0 bps");
  assert.equal(formatBitrate(null), NO_DATA);
  assert.equal(formatBitrate(undefined), NO_DATA);
  assert.equal(formatBitrate(Number.NaN), NO_DATA);
  assert.equal(formatBitrate(-1), NO_DATA);
  assert.deepEqual(bitrateParts(null), { value: NO_DATA, num: null, decimals: 0, unit: "" });
  assert.deepEqual(bitrateParts(84_240_000), { value: "84.2", num: 84.2, decimals: 1, unit: "Mbps" });
});

test("data volume is decimal, memory is binary", () => {
  assert.equal(formatBytes(100_000_000_000), "100.00 GB");
  assert.equal(formatBytes(1_500_000, 1), "1.5 MB");
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(null), NO_DATA);
  assert.equal(formatBinaryBytes(1024 * 1024 * 512, 0), "512 MiB");
  assert.equal(formatBinaryBytes(undefined), NO_DATA);
});

test("plan caps are entered in GB and legacy GiB caps read back as typed", () => {
  assert.equal(gbToBytes(100), 100_000_000_000);
  assert.deepEqual(quotaBytesToGbField(100_000_000_000), { gb: 100, legacyBinary: false });
  // Saved by an older version as 100 * 1024^3 after the owner typed "100".
  assert.deepEqual(quotaBytesToGbField(100 * 1024 ** 3), { gb: 100, legacyBinary: true });
  assert.deepEqual(quotaBytesToGbField(0), { gb: null, legacyBinary: false });
  assert.deepEqual(quotaBytesToGbField(null), { gb: null, legacyBinary: false });
  assert.deepEqual(quotaBytesToGbField(2_500_000_000), { gb: 2.5, legacyBinary: false });
});

test("temperature and unit helpers are consistent", () => {
  assert.equal(formatTemp(54), "54 °C");
  assert.equal(formatTemp(54, "fahrenheit"), "129.2 °F");
  assert.equal(formatTemp(null), NO_DATA);
  assert.equal(withUnit(-92, "dBm"), "-92 dBm");
  assert.equal(withUnit(null, "dB"), NO_DATA);
  assert.equal(formatMbps(842.37), "842");
  assert.equal(formatMbps(8.4237), "8.42");
  assert.equal(formatMbps(null), NO_DATA);
});

test("durations", () => {
  assert.equal(formatDuration(59), "59s");
  assert.equal(formatDuration(3723), "1h 2m 3s");
  assert.equal(formatDuration(90061), "1d 1h 1m");
  assert.equal(formatDuration(null), NO_DATA);
});

test("fmtSigned uses a true minus sign and the no-data dash", async () => {
  const { fmtSigned } = await import("../format.ts");
  assert.equal(fmtSigned(-75), "−75");
  assert.equal(fmtSigned(22), "22");
  assert.equal(fmtSigned(3, { plus: true }), "+3");
  assert.equal(fmtSigned(-10.44, { decimals: 1 }), "−10.4");
  assert.equal(fmtSigned(null), NO_DATA);
  assert.equal(fmtSigned(Number.NaN), NO_DATA);
});
