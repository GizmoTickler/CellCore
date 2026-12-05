/**
 * Fixtures for the Cellular section: Advanced Radio (tuning, DSP), Cell Lock, Cell Scan, the
 * tower finder and the Antenna Aim stream. Shapes follow the `apiFetch<...>()` type arguments in
 * src/pages/CellularPage.tsx, src/pages/cellular/* and src/components/TowerFinderCard.tsx.
 *
 * Scenarios reuse the link states of the other fixtures to show the states of these views:
 *   online     nothing locked, a finished survey, four healthy receive chains
 *   failover   a 5G cell lock that is holding
 *   degraded   a lock the dead-man switch bypassed, a survey in progress, weak chains
 *   empty      no profiles, no neighbours, no survey, no pinned tower, no home location
 */
const empty = (ctx) => ctx.scenario === "empty";
const round1 = (n) => Math.round(n * 10) / 10;

/* ── Antenna Aim: a slow sweep past the best spot, sampled every 400 ms ── */

const CHAIN_OFFSET = [-5.3, 1.7, -1.3, 4.7];
const CHAIN_SINR = [22, 22, 11, 11];

/** Mean RSRP `age` seconds ago: rises to a best spot about 22 s back, then settles 2 dB under it. */
function sweep(age, weak) {
  const base = weak ? -112 : -75.6;
  const hump = 2.6 * Math.exp(-(((age - 22) / 9) ** 2));
  const approach = age > 22 ? -Math.min(5, (age - 22) * 0.16) : 0;
  const ripple = 0.35 * Math.sin(age * 1.9) + 0.2 * Math.sin(age * 0.63 + 1);
  return base + hump + approach + ripple;
}

const aim = { active: false, keepAwake: true, startedAt: 0, samples: 0, peak: [null, null, null, null], peakSinr: [null, null, null, null], peakMean: null };

function resetPeaks(chain) {
  if (chain == null) {
    aim.peak = [null, null, null, null];
    aim.peakSinr = [null, null, null, null];
    aim.peakMean = null;
  } else {
    aim.peak[chain] = null;
    aim.peakSinr[chain] = null;
  }
}

function alignAt(ctx, atMs) {
  const weak = ctx.scenario === "degraded";
  const none = ctx.scenario === "noservice" || ctx.scenario === "radio-off";
  const age = (ctx.now - atMs) / 1000;
  const mean = sweep(age, weak);
  const awake = aim.keepAwake ? 4 : 2;
  const rsrp = CHAIN_OFFSET.map((o, i) => (none || i >= awake ? null : Math.round(mean + o + 0.4 * Math.sin(age * 1.3 + i))));
  const sinr = CHAIN_SINR.map((s, i) => (none || i >= awake ? null : weak ? [1, 4, -1, 2][i] : s + Math.round(Math.sin(age * 0.5 + i))));
  const rsrq = rsrp.map((v) => (v == null ? null : weak ? -17 : -10));
  rsrp.forEach((v, i) => {
    if (v != null && (aim.peak[i] == null || v > aim.peak[i])) aim.peak[i] = v;
    if (sinr[i] != null && (aim.peakSinr[i] == null || sinr[i] > aim.peakSinr[i])) aim.peakSinr[i] = sinr[i];
  });
  const live = rsrp.filter((v) => v != null);
  const meanNow = live.length ? round1(live.reduce((a, b) => a + b, 0) / live.length) : null;
  if (meanNow != null && (aim.peakMean == null || meanNow > aim.peakMean)) aim.peakMean = meanNow;
  aim.samples += 1;
  return {
    active: aim.active,
    expiresAt: Math.floor(ctx.now / 1000) + 300,
    rsrp,
    sinr,
    rsrq,
    peakRsrp: [...aim.peak],
    peakSinr: [...aim.peakSinr],
    samples: aim.samples,
    updatedAt: Math.floor(atMs / 1000),
    updatedAtMs: atMs,
    keepAwake: aim.keepAwake,
    peakMeanRsrp: aim.peakMean,
    peakMeanSinr: weak ? 2 : 17,
    rsrpSpread: live.length >= 2 ? Math.max(...live) - Math.min(...live) : null,
    pair01Skew: rsrp[0] != null && rsrp[1] != null ? Math.abs(rsrp[0] - rsrp[1]) : null,
    pair23Skew: rsrp[2] != null && rsrp[3] != null ? Math.abs(rsrp[2] - rsrp[3]) : null,
    activeChains: live.length,
    servingPci: none ? null : 589,
    servingBand: none ? "" : "n41",
    servingRat: none ? "" : "NR5G-SA",
    rrcState: none ? "" : "CONNECTED",
    caCount: none ? 0 : weak ? 2 : 4,
    caTotalMhz: none ? 0 : weak ? 105 : 200,
    ssbBeamId: none ? null : 3,
    nr5gPathlossDb: none ? null : weak ? 131 : 98,
    nr5gTxPwr: none ? null : weak ? "23" : "12",
    nr5gMcs: none ? null : weak ? 6 : 24,
    nr5gRi: none ? null : weak ? 1 : 2,
    nr5gCqi: none ? null : weak ? 5 : 13,
    taMeters: none ? null : 1797,
    mimoLayers: none
      ? []
      : [
          { arfcn: 501390, band: "n41", dlLayers: weak ? 2 : 4, ulLayers: 2 },
          { arfcn: 426530, band: "n66", dlLayers: 2, ulLayers: 1 },
        ],
  };
}

/**
 * Frames for the Antenna Aim stream. Nothing is sent until the view asks for it (POST align).
 * The first tick afterwards carries the last minute of samples, so the trace is drawn at once;
 * after that, the samples of the past second.
 */
export function cellularFrames(ctx, tick = 99) {
  if (!aim.active) return [];
  const frames = [];
  const step = 400;
  // Every open connection gets the backfill: the page that asked may not be the first to tick.
  const from = tick <= 1 || ctx.now - aim.startedAt < 1500 ? ctx.now - 58_000 : ctx.now - 800;
  for (let at = from; at <= ctx.now; at += step) frames.push({ channel: "antenna_align", align: alignAt(ctx, at) });
  return frames;
}

/* ── Cell Scan ── */

const NEIGHBORS = [
  { rat: "NR5G", type: "intra", arfcn: 501390, pci: 212, rsrp: -84, rsrq: -11, sinr: 9, srxlev: 44, band: "n41", raw: '+QENG: "neighbourcell intra","NR5G",501390,212,-84,-11,9,44' },
  { rat: "NR5G", type: "intra", arfcn: 501390, pci: 77, rsrp: -93, rsrq: -13, sinr: 3, srxlev: 35, band: "n41", raw: '+QENG: "neighbourcell intra","NR5G",501390,77,-93,-13,3,35' },
  { rat: "NR5G", type: "inter", arfcn: 126270, pci: 301, rsrp: -97, rsrq: -12, sinr: 6, srxlev: 31, band: "n71", raw: '+QENG: "neighbourcell inter","NR5G",126270,301,-97,-12,6,31' },
  { rat: "LTE", type: "inter", arfcn: 66786, pci: 148, rsrp: -101, rsrq: -14, sinr: 4, srxlev: 27, band: "66", raw: '+QENG: "neighbourcell inter","LTE",66786,148,-14,-101,-72,4' },
  { rat: "LTE", type: "inter", arfcn: 5035, pci: 402, rsrp: -109, rsrq: -16, sinr: null, srxlev: 19, band: "12", raw: '+QENG: "neighbourcell inter","LTE",5035,402,-16,-109,-80,-' },
];

const SURVEY = [
  { rat: "NR5G", mcc: "310", mnc: "260", arfcn: 501390, pci: 589, rsrp: -75, rsrq: -10, scs: "30", band: "41" },
  { rat: "NR5G", mcc: "310", mnc: "260", arfcn: 521310, pci: 589, rsrp: -78, rsrq: -11, scs: "30", band: "41" },
  { rat: "NR5G", mcc: "310", mnc: "260", arfcn: 501390, pci: 212, rsrp: -84, rsrq: -11, scs: "30", band: "41" },
  { rat: "NR5G", mcc: "310", mnc: "260", arfcn: 126270, pci: 301, rsrp: -97, rsrq: -12, scs: "15", band: "71" },
  { rat: "LTE", mcc: "310", mnc: "260", arfcn: 66786, pci: 148, rsrp: -101, rsrq: -14, scs: "", band: "66" },
  { rat: "LTE", mcc: "310", mnc: "260", arfcn: 5035, pci: 402, rsrp: -109, rsrq: -16, scs: "", band: "12" },
  { rat: "NR5G", mcc: "310", mnc: "410", arfcn: 648672, pci: 433, rsrp: -92, rsrq: -12, scs: "30", band: "77" },
  { rat: "LTE", mcc: "310", mnc: "410", arfcn: 5110, pci: 261, rsrp: -99, rsrq: -13, scs: "", band: "12" },
  { rat: "LTE", mcc: "310", mnc: "410", arfcn: 66986, pci: 261, rsrp: -104, rsrq: -15, scs: "", band: "66" },
  { rat: "NR5G", mcc: "311", mnc: "480", arfcn: 653334, pci: 118, rsrp: -106, rsrq: -14, scs: "30", band: "77" },
  { rat: "LTE", mcc: "311", mnc: "480", arfcn: 5230, pci: 96, rsrp: -112, rsrq: -17, scs: "", band: "13" },
];

function scan(ctx) {
  const none = ctx.scenario === "noservice" || ctx.scenario === "radio-off";
  if (empty(ctx) || none) return { neighbors: [], scanRunning: false, scanResult: null };
  if (ctx.scenario === "degraded") return { neighbors: NEIGHBORS.slice(1), scanRunning: true, scanResult: { status: "running", entries: [] } };
  const d = new Date(ctx.now - 14 * 60_000);
  const stamp = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")} ${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  return { neighbors: NEIGHBORS, scanRunning: false, scanResult: { status: "completed", timestamp: stamp, entries: SURVEY } };
}

/* ── Advanced Radio ── */

function tuning(ctx) {
  const weak = ctx.scenario === "degraded";
  return {
    status: "success",
    tuning: {
      lteCaEnabled: true,
      nrCaEnabled: true,
      lte4mimoEnabled: true,
      nr4mimoEnabled: true,
      nrUl256qamFr1: true,
      nrUl256qamFr2: null,
      dssEnabled: true,
      nrdcEnabled: false,
      ratAcqOrder: "NR5G:LTE:WCDMA",
      lteCdrxEnabled: false,
      nrCdrxEnabled: false,
      rrcInactiveEnabled: true,
      dataCentric: true,
      overheatIndEnabled: true,
      lteBandPriority: ["66", "2", "12"],
      nr5gBandPriority: ["41", "25", "71"],
      nr5gPrefFreqList: ["501390:30", "521310:30"],
      nr5gEarfcnLock: [],
      eventA3Enabled: true,
      eventA3Offset: 6,
      simSlot: 1,
      simDetEnabled: true,
    },
    phy: {
      nr5gCsi: { mcs: weak ? 6 : 24, ri: weak ? 1 : 2, cqi: weak ? 5 : 13, pmi: 3 },
      lteCsi: null,
      nr5gMimoLayers: weak ? 2 : 4,
      nr5gActiveRank: weak ? 1 : 2,
      nr5gTxPwr: weak ? "23" : "12",
      nr5gTxPwrDetail: { puschDbm: weak ? 23 : 12, pucchDbm: weak ? 21 : 8, maxDbm: 26, srsDbm: weak ? 22 : 10, headroomDb: weak ? 1 : 14 },
      nr5gPathlossDb: weak ? 131 : 98,
      nr5gDlMcs: { mcs: weak ? 6 : 24, modOrder: weak ? 1 : 3, modulation: weak ? "QPSK" : "256QAM" },
      nr5gUlMcs: { mcs: weak ? 4 : 19, modOrder: weak ? 1 : 2, modulation: weak ? "QPSK" : "64QAM" },
      ssbBeams: [
        { pci: 589, beamId: 3, servingBeamId: 3, rsrpDbm: weak ? -112 : -75, rsrqDb: -10, isServing: true },
        { pci: 589, beamId: 2, servingBeamId: 3, rsrpDbm: weak ? -116 : -81, rsrqDb: -11, isServing: false },
        { pci: 589, beamId: 4, servingBeamId: 3, rsrpDbm: weak ? -119 : -86, rsrqDb: -12, isServing: false },
        { pci: 212, beamId: 1, servingBeamId: 3, rsrpDbm: weak ? -121 : -93, rsrqDb: -13, isServing: false },
      ],
      qosBearers: [
        { cid: 1, apn: "fast.t-mobile.com", qfi: 1, fiveQi: 9, priorityLabel: "Default data, best effort" },
        { cid: 2, apn: "ims", qfi: 2, fiveQi: 5, priorityLabel: "IMS signalling" },
      ],
      ambrCaps: [
        { apn: "fast.t-mobile.com", ulMbps: 500, dlMbps: 4000 },
        { apn: "ims", ulMbps: 1, dlMbps: 1 },
      ],
      nr5gAmbr: "4000/500",
      airSecurity: { rat: "NR5G", cipherId: 2, cipherName: "NEA2 (AES)", integrityId: 2, integrityName: "NIA2 (AES)", nullCipherAlert: false },
      rrcState: { rat: "NR5G", stateCode: 2, stateName: "CONNECTED" },
      rrcTimeSummary: "Connected 94 % of the last hour",
      cRnti: 0x4a2f,
      overheatInd: false,
      sfeEnabled: true,
    },
  };
}

function dsp(ctx) {
  return {
    status: "success",
    dsp: {
      qrtrAvailable: true,
      dspServiceCount: 7,
      capabilities: { tmd: true, sar: true, smartTransmit: true, antSwitch: true, locGnss: true, wmsSms: true, timeSvc: true },
      sarRfState: 0,
      sarLabel: "SAR state 0, no backoff",
      tmdDevices: [
        { name: "pa", maxLevel: 3, currentLevel: 0, requestedLevel: 0, throttling: false },
        { name: "pa_fr1", maxLevel: 3, currentLevel: 0, requestedLevel: 0, throttling: false },
        { name: "modem", maxLevel: 3, currentLevel: 0, requestedLevel: 0, throttling: false },
        { name: "modem_bw", maxLevel: 2, currentLevel: 0, requestedLevel: 0, throttling: false },
        { name: "cpuv_restriction_cold", maxLevel: 1, currentLevel: 0, requestedLevel: 0, throttling: false },
      ],
      anyThrottling: false,
      updatedAt: Math.floor(ctx.now / 1000) - 4,
    },
  };
}

/* ── Cell Lock ── */

function cellLock(ctx) {
  const locked = ctx.scenario === "failover" || ctx.scenario === "degraded";
  const bypassed = ctx.scenario === "degraded";
  return {
    lteRaw: '+QNWLOCK: "common/4g",0\r\n\r\nOK',
    nr5gRaw: locked ? '+QNWLOCK: "common/5g",589,501390,30,41\r\n\r\nOK' : '+QNWLOCK: "common/5g",0\r\n\r\nOK',
    saveCtrlRaw: locked ? '+QNWLOCK: "save_ctrl",0,1\r\n\r\nOK' : '+QNWLOCK: "save_ctrl",0,0\r\n\r\nOK',
    bypassed,
    cellLockDeadmanEnabled: true,
    cellLockDeadmanSecs: 180,
    schedule: {
      enabled: false,
      startTime: "01:00",
      endTime: "06:00",
      lteLock: "",
      nr5gLock: locked ? "589,501390,30,41" : "",
      ltePersist: false,
      nr5gPersist: locked,
      deadmanEnabled: true,
      deadmanSecs: 180,
      bypassed,
    },
  };
}

/* ── Tower finder ── */

function towerFinder(ctx) {
  const serving = {
    rat: "NR5G-SA",
    mcc: "310",
    mnc: "260",
    band: "n41",
    pci: 589,
    arfcn: 501390,
    tacHex: "00A1F0",
    tacDec: 41456,
    cellIdHex: "1A2B3C04E",
    nciDec: 7025713230,
    gnbId: 1715259,
    gnbId22: 1715259,
    sectorId: 78,
    enbId: null,
    taMeters: 1797,
    cellmapperUrl: "https://www.cellmapper.net/map?MCC=310&MNC=260&type=NR",
  };
  if (empty(ctx)) return { status: "success", home: null, hasOpencellidKey: false, pinnedTowers: [], serving, activeTarget: null };
  const tower = { id: "gnb-1715259", label: "n41 PCI 589", mcc: "310", mnc: "260", rat: "NR5G-SA", pci: 589, gnbId: 1715259, cellId: "1A2B3C04E", band: "n41", arfcn: 501390, lat: 47.6239, lon: -122.3212, source: "opencellid", savedAt: Math.floor(ctx.now / 1000) - 6 * 86400 };
  return {
    status: "success",
    home: { lat: 47.6101, lon: -122.3344, label: "Home" },
    hasOpencellidKey: true,
    pinnedTowers: [tower],
    serving,
    activeTarget: { tower, bearingDeg: 33, cardinal: "NE", distanceMeters: 1826, taMeters: 1797, taDeltaMeters: 29 },
  };
}

export const cellularRoutes = {
  "/api/v1/cellular/tuning": tuning,
  "/api/v1/cellular/dsp": dsp,
  "/api/v1/cellular/cell-lock": cellLock,
  "/api/v1/cellular/scan": scan,
  "/api/v1/cellular/tower-finder": towerFinder,
  "PUT /api/v1/cellular/tower-finder": towerFinder,
  "POST /api/v1/cellular/tower-finder/lookup": () => ({ found: true, lat: 47.6239, lon: -122.3212, accuracyMeters: 140, source: "OpenCelliD" }),
  "/api/v1/modem/secrets": { iccid: "8901260000000000001", imsi: "310260000000001", imei: "860000000000001" },
  "POST /api/v1/cellular/align": (ctx) => {
    const b = ctx.body ?? {};
    // Every page that opens the view starts the stream; each one gets the last minute again.
    if (b.active && !b.resetPeaks && (!aim.active || ctx.now - aim.startedAt > 3000)) {
      aim.startedAt = ctx.now;
      if (!aim.active) {
        aim.samples = 0;
        resetPeaks();
      }
    }
    aim.active = Boolean(b.active);
    if (typeof b.keepAwake === "boolean" && b.active) aim.keepAwake = b.keepAwake;
    if (b.resetPeaks) resetPeaks();
    if (typeof b.resetChain === "number") resetPeaks(b.resetChain);
    return { status: "success", align: alignAt(ctx, ctx.now) };
  },
};
