/**
 * One fixture per GET endpoint the section views read (everything the Status page and the shell
 * do not already get from core.mjs). Keys are paths, or "METHOD path" for a write that needs a
 * particular answer. A value is the JSON body or a function `(ctx) => body`, where ctx is
 * `{ scenario, version, url, now, body }`. Return `{ __status: 409, error: "..." }` for an error.
 *
 * When a view shows "No fixture for ..." or stays empty, open /__mock/log on the mock server:
 * it lists every GET that fell through. Add the entry here, next to its section. The shape to
 * return is the type argument of the view's `apiFetch<...>()` call.
 *
 * Still without a fixture (their views render the load-error or empty state):
 *   network: dataplane/status, dataplane/profiles,
 *   vpn/cloudflared, vpn/tailscale         diagnostics: modem/at/classify
 *   system: logs, notify, admin/backup, security/audit, system/acme, audit
 *   admin: everything under /api/v1/admin/
 */
import { cellularRoutes } from "./cellular.mjs";

const sec = (ctx) => Math.floor(ctx.now / 1000);
const empty = (ctx) => ctx.scenario === "empty";

function latency(ctx) {
  const lossy = ctx.scenario === "degraded";
  const down = ctx.scenario === "offline" || ctx.scenario === "noservice" || ctx.scenario === "radio-off";
  const data = [];
  for (let i = 179; i >= 0; i--) {
    const ts = ctx.now - i * 20_000;
    const wave = 31 + 9 * Math.sin(i / 7) + 5 * Math.sin(i / 2.3);
    const ok = down ? i > 12 : lossy ? i % 4 !== 0 : i !== 61;
    data.push({ timestamp: new Date(ts).toISOString(), ts, host: "1.1.1.1", latency: ok ? Math.round((lossy ? wave * 4.2 : wave) * 10) / 10 : 0, packetLoss: ok ? 0 : 100, ok });
  }
  return { window: "1h", data: empty(ctx) ? [] : data, config: { enabled: true, host: "1.1.1.1", interval: 20, keepAlive: false } };
}

export const viewRoutes = {
  /* ── Cellular ── */
  "/api/v1/cellular/profiles": (ctx) => ({
    profiles: empty(ctx)
      ? []
      : [
          { id: "home", index: 0, name: "Home 5G", iccid: "8901260000000000001", apn: "fast.t-mobile.com", pdp_type: "IPV4V6", network_type: "AUTO", sa_nr5g_bands: "41:71", ttl: "65" },
          { id: "travel", index: 1, name: "Travel SIM", iccid: "8901410000000000002", apn: "broadband", pdp_type: "IPV4V6", network_type: "LTE:NR5G", lte_bands: "2:4:12:66", ttl: "" },
        ],
    mbnProfiles: [
      { index: 0, selected: true, activated: true, name: "Commercial-TMO", version: "0x05010515", date: "2025-03-14" },
      { index: 1, selected: false, activated: false, name: "ROW_Commercial", version: "0x05010824", date: "2025-01-09" },
      { index: 2, selected: false, activated: false, name: "VoLTE-ATT", version: "0x0501033C", date: "2024-11-21" },
    ],
    mbnAutoSel: true,
    profileInUse: 0,
    apnRaw: '+CGDCONT: 1,"IPV4V6","fast.t-mobile.com","0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0",0,0,0,0\r\n+CGDCONT: 2,"IPV4V6","ims","0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0",0,0,0,0\r\n\r\nOK',
  }),
  "/api/v1/cellular/bands": {
    lteBands: ["2", "4", "5", "12", "13", "14", "17", "25", "26", "30", "41", "48", "66", "71"],
    nsaNr5gBands: ["2", "5", "25", "41", "66", "71", "77", "78"],
    nr5gBands: ["25", "41", "66", "71", "77"],
    policyRaw:
      '+QNWPREFCFG: "mode_pref",AUTO\r\n+QNWPREFCFG: "lte_band",2:4:5:12:13:14:17:25:26:30:41:48:66:71\r\n+QNWPREFCFG: "nsa_nr5g_band",2:5:25:41:66:71:77:78\r\n+QNWPREFCFG: "nr5g_band",25:41:66:71:77\r\n\r\nOK',
    widenedForFailover: false,
  },
  "/api/v1/cellular/mode": { modePref: "AUTO", nr5gDisableMode: 0, simSlot: 1, apnRaw: '+CGDCONT: 1,"IPV4V6","fast.t-mobile.com"\r\n\r\nOK' },
  "/api/v1/cellular/cell-lock": (ctx) => ({
    lteRaw: '+QNWLOCK: "common/4g",0\r\n\r\nOK',
    nr5gRaw: '+QNWLOCK: "common/5g",0\r\n\r\nOK',
    saveCtrlRaw: '+QNWLOCK: "save_ctrl",0,0\r\n\r\nOK',
    bypassed: false,
    bypassReason: "none",
    inForce: true,
    cellLockDeadmanEnabled: true,
    cellLockDeadmanSecs: 180,
    schedule: { enabled: false, startTime: "01:00", endTime: "06:00", lteLock: "", nr5gLock: "589,501390,30,41", nrArfcnLock: [], ltePersist: false, nr5gPersist: false, deadmanEnabled: true, deadmanSecs: 180, bypassed: false },
  }),

  // Advanced Radio, Cell Lock, Cell Scan, tower finder, Antenna Aim: fixtures/cellular.mjs.
  ...cellularRoutes,

  "/api/v1/cellular/esim": (ctx) => ({
    status: "ok",
    supported: true,
    euiccPresent: ctx.scenario !== "noservice",
    slot: 1,
    eid: ctx.scenario === "noservice" ? null : "89049032001008882600012345678901",
    svn: ctx.scenario === "noservice" ? null : "2.2.0",
    reason: ctx.scenario === "noservice" ? "No SIM or eSIM card in slot 1" : null,
    profiles:
      empty(ctx) || ctx.scenario === "noservice"
        ? []
        : [
            {
              iccid: "8901260012345678901",
              isdpAid: "A0000005591010FFFFFFFF8900001300",
              profileState: "enabled",
              profileNickname: "Primary 5G",
              serviceProviderName: "Carrier 5G",
              profileName: "5G Unlimited eSIM",
              profileClass: "operational",
            },
            {
              iccid: "8901410098765432109",
              isdpAid: "A0000005591010FFFFFFFF8900001400",
              profileState: "disabled",
              profileNickname: "Backup Travel",
              serviceProviderName: "RoamNet",
              profileName: "Global Data Pass",
              profileClass: "operational",
            },
          ],
    pendingNotifications: ctx.scenario === "noservice" ? null : 1,
    slots: [
      { slot: 1, card: ctx.scenario === "noservice" ? "absent" : "present", active: true, euicc: ctx.scenario !== "noservice" },
      { slot: 2, card: "absent", active: false, euicc: false },
    ],
  }),
  "/api/v1/cellular/gnss": (ctx) => {
    const noFix = empty(ctx) || ctx.scenario === "offline" || ctx.scenario === "radio-off";
    const base = {
      status: "ok",
      supported: true,
      serviceAvailable: true,
      enabled: !empty(ctx),
      autoSyncOrigin: false,
      fixStatus: noFix ? "no_fix" : "3d",
      constellations: noFix
        ? {
            gps: { visible: 0, used: 0 },
            glonass: { visible: 0, used: 0 },
            galileo: { visible: 0, used: 0 },
            beidou: { visible: 0, used: 0 },
          }
        : {
            gps: { visible: 8, used: 6 },
            glonass: { visible: 5, used: 3 },
            galileo: { visible: 4, used: 3 },
            beidou: { visible: 3, used: 1 },
          },
      satellitesVisible: noFix ? 0 : 20,
      satellitesUsed: noFix ? 0 : 13,
      updatedAt: noFix ? 0 : sec(ctx) - 2,
    };
    if (noFix) return base;
    return {
      ...base,
      sessionStatus: "success",
      latitude: 37.774929,
      longitude: -122.419416,
      horUncCircularM: 3.4,
      altitudeWrtEllipsoidM: 48.2,
      altitudeMslM: 79.6,
      speedHorizontalMps: 0.1,
      headingDeg: 142.5,
      timestampUtcMs: ctx.now - 2000,
      dop: { pdop: 1.4, hdop: 0.8, vdop: 1.1 },
      peakCn0DbHz: 44.6,
    };
  },
  "/api/v1/cellular/ussd": (ctx) => ({
    status: "ok",
    supported: true,
    serviceAvailable: true,
    state: empty(ctx) ? "idle" : "completed",
    awaitingReply: false,
    ...(empty(ctx)
      ? {}
      : {
          lastResponse: "Account active. High-speed 5G data remaining: Unlimited.",
          notificationType: "no_further_action",
        }),
    updatedAt: empty(ctx) ? 0 : sec(ctx) - 420,
    history: empty(ctx)
      ? []
      : [
          { direction: "outbound", text: "#932#", timestamp: sec(ctx) - 422 },
          {
            direction: "inbound",
            text: "Account active. High-speed 5G data remaining: Unlimited.",
            notificationType: "no_further_action",
            timestamp: sec(ctx) - 420,
          },
        ],
  }),

  /* ── Network & Dataplane ── */
  "/api/v1/network/lan": (ctx) => ({
    lanIp: { gatewayIp: "192.168.225.1", poolStart: "192.168.225.20", poolEnd: "192.168.225.60", netmask: "255.255.255.0" },
    mpdnRules: [],
    arpClients: empty(ctx)
      ? []
      : [
          { hostname: "router10", ip: "192.168.225.20", mac: "bc:24:11:5a:10:02" },
          { hostname: "laptop", ip: "192.168.225.34", mac: "f0:2f:74:c1:9e:11" },
        ],
    ethSupportedSpeeds: ["100", "1000", "2500", "5000", "10000"],
    ethLink: { currentLimit: "auto", actualSpeed: "2500Mb/s", supportedSpeeds: ["100", "1000", "2500", "5000", "10000"] },
    ttl: { enabled: true, ttl: 65, hl: 65 },
    mtu: { enabled: false, value: 1500 },
    dns: { uciOption: "peerdns", custom: null },
  }),
  "/api/v1/dataplane/shaper": (ctx) => ({
    status: "ok",
    config: {
      mode: empty(ctx) ? "off" : "phy_coupled",
      iface: null,
      staticUlMbps: 50.0,
      minUlMbps: 5.0,
      maxUlMbps: 150.0,
      headroomFactor: 0.85,
      rttInflationMs: 18.0,
      ecn: true,
    },
    runtime: empty(ctx)
      ? {
          active: false,
          iface: null,
          backend: "none",
          targetUlMbps: 0,
          appliedUlMbps: 0,
          lastPhyCeilingMbps: 0,
          lastPreCongestionSignal: "none",
          lastRttInflationMs: null,
          backedOff: false,
          updatedAtMs: ctx.now,
          lastError: null,
          qdiscs: [],
          shadowPolicy: {
            actionId: 1,
            effectiveMode: "observe",
            allowedToWrite: false,
            wouldRecommend: false,
            policyRevision: 1,
            expiresInMs: 0,
            owner: "none",
            routerOwnershipProven: false,
            denial: "no_preexisting_shaper",
            reductionPermille: 0,
            baselineUlMbps: 50.0,
            proposedUlMbps: 50.0,
          },
        }
      : {
          active: true,
          iface: "rmnet_data0",
          backend: "tbf_fq_codel",
          targetUlMbps: ctx.scenario === "degraded" ? 12.1 : 83.6,
          appliedUlMbps: ctx.scenario === "degraded" ? 12.1 : 83.6,
          lastPhyCeilingMbps: ctx.scenario === "degraded" ? 14.2 : 98.4,
          lastPreCongestionSignal: ctx.scenario === "degraded" ? "ul_power_limited" : "none",
          lastRttInflationMs: ctx.scenario === "degraded" ? 26.4 : 4.2,
          backedOff: ctx.scenario === "degraded",
          updatedAtMs: ctx.now - 250,
          lastError: null,
          shadowPolicy: {
            actionId: 42,
            effectiveMode: ctx.scenario === "degraded" ? "recommend" : "observe",
            allowedToWrite: false,
            wouldRecommend: ctx.scenario === "degraded",
            policyRevision: 1,
            expiresInMs: 55_000,
            owner: "modem",
            routerOwnershipProven: true,
            denial: null,
            reductionPermille: ctx.scenario === "degraded" ? 100 : 0,
            baselineUlMbps: ctx.scenario === "degraded" ? 12.1 : 83.6,
            proposedUlMbps: ctx.scenario === "degraded" ? 10.9 : 83.6,
          },
          qdiscs: [
            {
              ifindex: 12,
              kind: "tbf",
              handle: 0x00010000,
              parent: 0xffffffff,
              bytes: 184_210_944,
              packets: 214_512,
              drops: 12,
              overlimits: 842,
              qlen: 0,
              backlog: 0,
            },
            {
              ifindex: 12,
              kind: "fq_codel",
              handle: 0x00100000,
              parent: 0x00010001,
              bytes: 184_210_944,
              packets: 214_512,
              drops: 4,
              overlimits: 0,
              qlen: 0,
              backlog: 0,
            },
          ],
        },
  }),
  "/api/v1/dataplane/clat": (ctx) => ({
    status: "ok",
    config: {
      mode: empty(ctx) ? "off" : "auto",
      iface: "clat0",
      fallbackNat64Prefix: "64:ff9b::/96",
    },
    runtime: empty(ctx)
      ? {
          active: false,
          iface: "clat0",
          wanIface: null,
          localV4: null,
          localV6: null,
          nat64Prefix: null,
          nat64Source: "none",
          mtu: null,
          txV4ToV6Packets: 0,
          rxV6ToV4Packets: 0,
          translateErrors: 0,
          updatedAtMs: ctx.now,
          lastError: null,
        }
      : {
          active: true,
          iface: "clat0",
          wanIface: "rmnet_data0",
          localV4: "192.0.0.2/29",
          localV6: "2001:db8:464c:1::464c:2/128",
          nat64Prefix: "64:ff9b::/96",
          nat64Source: "rfc7050",
          mtu: 1408,
          txV4ToV6Packets: 48_912,
          rxV6ToV4Packets: 61_304,
          translateErrors: 0,
          updatedAtMs: ctx.now - 500,
          lastError: null,
        },
  }),
  "/api/v1/dataplane/slices": (ctx) => ({
    status: "ok",
    config: {
      slices: empty(ctx)
        ? []
        : [
            {
              id: "iot",
              name: "IoT Telemetry",
              enabled: true,
              profileIndex: 2,
              ipFamily: "ipv4v6",
              muxId: 3,
              vlanId: 100,
              parentIface: "eth0",
              forwardingMode: "nat",
              ipptMac: null,
              subnetCidr: "10.200.10.1/24",
            },
          ],
    },
    runtime: empty(ctx)
      ? []
      : [
          {
            id: "iot",
            enabled: true,
            vlanIface: "eth0.100",
            rmnetIface: "rmnet_data2",
            routeTable: 260,
            rulePriority: 2600,
            active: true,
            vlanUp: true,
            bearerState: "connected",
            ipv4: "100.77.18.14/30",
            ipv6: "2607:fb90:200:10::2/64",
            lastError: null,
            updatedAtMs: ctx.now - 1000,
            rxBytes: 48_213_004,
            txBytes: 9_120_442,
            devices: [
              { mac: "02:11:22:33:44:55", ip: "10.200.10.101", hostname: "meter", expiresAt: Math.floor(ctx.now / 1000) + 3000 },
              { mac: "02:11:22:33:44:56", ip: "10.200.10.102", hostname: "", expiresAt: Math.floor(ctx.now / 1000) + 2000 },
            ],
          },
        ],
    mainMuxId: 1,
  }),
  "/api/v1/vpn/wireguard": (ctx) => ({
    status: "ok",
    kernelAvailable: true,
    maxTunnels: 4,
    validIds: ["wg0", "wg1", "wg2", "wg3"],
    tunnels: empty(ctx)
      ? []
      : [
          {
            id: "wg0",
            name: "Site-to-Site Lab",
            enabled: true,
            hasPrivateKey: true,
            publicKey: "q2h5eW91dHViZWRlbW9wdWJsaWNrZXkwMDAwMDAwMDE=",
            addresses: ["10.66.66.2/32", "fd42:42:42::2/128"],
            mtu: 1420,
            listenPort: 51820,
            liveListenPort: 51820,
            fwmark: 0,
            routingMode: "split",
            masquerade: true,
            up: ctx.scenario !== "offline",
            rxBytes: 128_441_920,
            txBytes: 42_118_400,
            peers: [
              {
                publicKey: "cGVlcnB1YmxpY2tleTAwMDAwMDAwMDAwMDAwMDAwMDI=",
                hasPresharedKey: true,
                endpoint: "vpn.example.net:51820",
                liveEndpoint: "198.51.100.10:51820",
                allowedIps: ["10.66.66.0/24", "fd42:42:42::/64"],
                persistentKeepalive: 25,
                lastHandshake: sec(ctx) - 42,
                handshakeAge: 42,
                rxBytes: 128_441_920,
                txBytes: 42_118_400,
              },
            ],
            exportedConf:
              "[Interface]\nPrivateKey = <REDACTED>\nAddress = 10.66.66.2/32, fd42:42:42::2/128\nListenPort = 51820\nMTU = 1420\n\n[Peer]\nPublicKey = cGVlcnB1YmxpY2tleTAwMDAwMDAwMDAwMDAwMDAwMDI=\nPresharedKey = <REDACTED>\nEndpoint = vpn.example.net:51820\nAllowedIPs = 10.66.66.0/24, fd42:42:42::/64\nPersistentKeepalive = 25\n",
          },
        ],
  }),

  "/api/v1/assurance": (ctx) => {
    if (ctx.scenario === "v6-fallback") return { __status: 404, status: "error", error: "not found" };
    const down = ctx.scenario === "offline" || ctx.scenario === "noservice" || ctx.scenario === "radio-off";
    const passthrough = ctx.scenario === "passthrough-v4";
    const shortTtl = ctx.scenario === "short-ttl";
    const gen = { boot: 1, sim: 1, bearer: down ? 2 : 1, mode: 1 };
    const ttl = shortTtl ? 3_000 : 55_000;
    if (down) {
      return {
        schemaVersion: 1,
        epoch: "mock-epoch-v7",
        coverage: "gateway_transport",
        paths: [
          { family: "v4", vantage: "gateway", generation: gen, ageMs: null, expiresInMs: null, verdict: "disconnected", reasonCodes: ["no_bearer"] },
          { family: "v4", vantage: "downstream", generation: gen, ageMs: null, expiresInMs: null, verdict: "disconnected", reasonCodes: ["no_bearer"] },
          { family: "v6", vantage: "gateway", generation: gen, ageMs: null, expiresInMs: null, verdict: "disconnected", reasonCodes: ["no_bearer"] },
          { family: "v6", vantage: "downstream", generation: gen, ageMs: null, expiresInMs: null, verdict: "disconnected", reasonCodes: ["no_bearer"] },
        ],
      };
    }
    return {
      schemaVersion: 1,
      epoch: "mock-epoch-v7",
      coverage: "gateway_transport",
      paths: [
        {
          family: "v4",
          vantage: "gateway",
          generation: gen,
          ageMs: passthrough ? null : 1200,
          expiresInMs: passthrough ? null : ttl,
          verdict: passthrough ? "unsupported" : "verified",
          reasonCodes: [passthrough ? "passthrough" : "transport_pass"],
        },
        {
          family: "v4",
          vantage: "downstream",
          generation: gen,
          ageMs: passthrough ? null : 3100,
          expiresInMs: passthrough ? null : ttl,
          verdict: passthrough ? "unverified" : "verified",
          reasonCodes: [passthrough ? "no_router_evidence" : "router_pass"],
        },
        {
          family: "v6",
          vantage: "gateway",
          generation: gen,
          ageMs: 1200,
          expiresInMs: ttl,
          verdict: "verified",
          reasonCodes: ["transport_pass"],
        },
        {
          family: "v6",
          vantage: "downstream",
          generation: gen,
          ageMs: 3100,
          expiresInMs: ttl,
          verdict: "verified",
          reasonCodes: ["router_pass"],
        },
      ],
    };
  },
  "/api/v1/assurance/incidents": (ctx) => {
    if (ctx.scenario === "v6-fallback") return { __status: 404, status: "error", error: "not found" };
    const gen = { boot: 1, sim: 1, bearer: 1, mode: 1 };
    const isDns = ctx.scenario === "dns-degraded";
    const isDown = ctx.scenario === "offline";
    const isDegraded = ctx.scenario === "degraded";
    const incidents = isDns
      ? [
          {
            id: 71,
            generation: gen,
            family: "v4",
            vantage: "downstream",
            service: "dns",
            ageMs: 14_000,
            endAgeMs: null,
            state: "open",
            nearbyEventIds: [400, 399],
            reasonCodes: ["downstream_failure_streak"],
            diagnosis: {
              ruleVersion: 1,
              primaryAtOpen: "dns",
              rankedAtOpen: [
                {
                  cause: "dns",
                  confidence: "high",
                  supportingIds: [101, 102],
                  contraryId: null,
                  nextCheck: "verify_dns_resolver_with_working_ip",
                },
              ],
              vetoCfunAtOpen: true,
              expiresInMs: 22_000,
            },
          },
        ]
      : isDown || isDegraded
        ? [
            {
              id: 70,
              generation: gen,
              family: "v4",
              vantage: "gateway",
              service: "transport",
              ageMs: 18_000,
              endAgeMs: null,
              state: "open",
              nearbyEventIds: [400],
              reasonCodes: ["transport_failure_streak"],
              diagnosis: {
                ruleVersion: 1,
                primaryAtOpen: isDown ? "rf_degradation" : "scheduling_pressure",
                rankedAtOpen: [
                  {
                    cause: isDown ? "rf_degradation" : "scheduling_pressure",
                    confidence: "medium",
                    supportingIds: [201, 202],
                    contraryId: null,
                    nextCheck: isDown ? "check_serving_rsrp_sinr_and_chains" : "check_ca_rank_and_ul_headroom",
                  },
                ],
                vetoCfunAtOpen: false,
                expiresInMs: 15_000,
              },
            },
          ]
        : ctx.scenario === "empty"
          ? []
          : [
              {
                id: 12,
                generation: gen,
                family: "v4",
                vantage: "gateway",
                service: "transport",
                ageMs: 320_000,
                endAgeMs: 240_000,
                state: "recovered",
                nearbyEventIds: [398],
                reasonCodes: ["transport_failure_streak"],
                diagnosis: {
                  ruleVersion: 1,
                  primaryAtOpen: "scheduling_pressure",
                  rankedAtOpen: [
                    {
                      cause: "scheduling_pressure",
                      confidence: "medium",
                      supportingIds: [11, 12],
                      contraryId: 13,
                      nextCheck: "check_ca_rank_and_ul_headroom",
                    },
                  ],
                  vetoCfunAtOpen: false,
                  expiresInMs: 0,
                },
              },
            ];
    const transitions = incidents.map((inc, idx) => ({
      cursor: idx + 1,
      id: inc.id,
      change: inc.state === "open" ? "opened" : "recovered",
      ageMs: inc.endAgeMs ?? inc.ageMs,
    }));
    return {
      schemaVersion: 1,
      epoch: "mock-epoch-v7",
      cursor: transitions.length,
      reset: false,
      lostSummaries: 0,
      lostTransitions: 0,
      incidents,
      transitions,
    };
  },
  "/api/v1/assurance/router": (ctx) => {
    if (ctx.scenario === "v6-fallback") return { __status: 404, status: "error", error: "not found" };
    const down = ctx.scenario === "offline" || ctx.scenario === "noservice" || ctx.scenario === "radio-off";
    const passthrough = ctx.scenario === "passthrough-v4";
    const gen = { boot: 1, sim: 1, bearer: down ? 2 : 1, mode: 1 };
    const owner = passthrough ? "unknown" : "none";
    return {
      schemaVersion: 1,
      epoch: "mock-epoch-v7",
      refreshIntervalMs: 60_000,
      maxTtlMs: 180_000,
      native: !down,
      shapingOwner: down ? "unknown" : owner,
      routerOwnershipProven: !down && !passthrough,
      reporterBound: !down,
      families: {
        v4: {
          generation: gen,
          lastSequence: down || passthrough ? 0 : 18,
          verdict: down ? "disconnected" : passthrough ? "unverified" : "verified",
          ageMs: down || passthrough ? null : 3100,
          ttlMs: down || passthrough ? null : 60_000,
          expiresInMs: down || passthrough ? null : 56_900,
          owner: down ? "unknown" : owner,
          reasonCodes: [down ? "no_bearer" : passthrough ? "no_router_evidence" : "router_pass"],
        },
        v6: {
          generation: gen,
          lastSequence: down ? 0 : 18,
          verdict: down ? "disconnected" : "verified",
          ageMs: down ? null : 3100,
          ttlMs: down ? null : 60_000,
          expiresInMs: down ? null : 56_900,
          owner: down ? "unknown" : "none",
          reasonCodes: [down ? "no_bearer" : "router_pass"],
        },
      },
    };
  },

  /* ── Diagnostics ── */
  "/api/v1/diagnostics/health": (ctx) => {
    const bad = ctx.scenario === "offline" || ctx.scenario === "noservice" || ctx.scenario === "radio-off";
    const checks = [
      { label: "Modem responds to AT", ok: true, detail: "RM551E-GL answered in 14 ms" },
      { label: "SIM ready", ok: ctx.scenario !== "noservice" || true, detail: "+CPIN: READY" },
      { label: "Registered on the network", ok: !bad, detail: bad ? "Not registered, searching" : "Home network, 5G SA" },
      { label: "Data session", ok: !bad, detail: bad ? "No bearer is connected" : "fast.t-mobile.com, IPv4v6" },
      { label: "Default route", ok: !bad, detail: bad ? "No default route" : "via rmnet_data1" },
      { label: "DNS resolves", ok: !bad, detail: bad ? "No answer from the carrier resolvers" : "cloudflare.com in 23 ms" },
      { label: "Internet reachable", ok: !bad && ctx.scenario !== "degraded", detail: bad ? "No reply from 1.1.1.1" : ctx.scenario === "degraded" ? "3 of 10 probes lost" : "1.1.1.1 in 31 ms" },
      { label: "Ethernet link", ok: true, detail: "eth0 at 2.5 Gb/s, full duplex" },
    ];
    const atChannel = { state: "answering", answering: true, silentForSecs: 0, failedCycles: 0, portOpens: 1, deferredReason: null, modemResets: 0, maxModemResets: 2, lastResetAgoSecs: null, lastResult: null };
    return { checks, passed: checks.filter((c) => c.ok).length, total: checks.length, atChannel };
  },
  "/api/v1/diagnostics/quecwatch": (ctx) => ({
    enabled: true,
    config: { pingTarget: "1.1.1.1", pingInterval: 20, pingFailures: 3, maxRetries: 5, connectionRefresh: true, autoSimFailover: false, preferredSimSlot: 1, simFailbackMins: 30, highLatencyMonitoring: true, latencyCeiling: 400 },
    runtime:
      ctx.scenario === "offline"
        ? { status: "recovering", message: "No reply from 1.1.1.1; refreshing the data session (attempt 2 of 5)", retry: 2, currentLatency: 0 }
        : { status: "monitoring", message: "Link healthy", retry: 0, currentLatency: ctx.scenario === "degraded" ? 138 : 31 },
  }),
  "/api/v1/diagnostics/latency": latency,
  "/api/v1/sms": (ctx) => ({
    messages: empty(ctx)
      ? []
      : [
          { indices: [3], sender: "456", timestamp: "2026-12-04 16:47:12", text: "T-Mobile: You've used 50 GB of high-speed data this cycle. Speeds are not reduced.", totalParts: 1, receivedParts: 1, reference: null, rawPdu: "", storage: "uim", transport: "qmi_wms" },
          { indices: [1, 2], sender: "+12065550142", timestamp: "2026-12-02 09:15:40", text: "Site visit moved to Thursday 10:00. The mast bracket arrives tomorrow, so the antenna can go up the same day if the weather holds.", reference: "41", totalParts: 2, receivedParts: 2, rawPdu: "", storage: "uim", transport: "qmi_wms" },
          { indices: [0], sender: "T-Mobile", timestamp: "2026-11-27 18:02:03", text: "Your bill is ready. $50.00 is due Dec 17.", totalParts: 1, receivedParts: 1, reference: null, rawPdu: "", storage: "nv", transport: "qmi_wms" },
        ],
    transport: "qmi_wms",
  }),

  /* ── System ── */
  "/api/v1/system/ota": (ctx) => ({
    package: "sdxpinn-cellcore",
    installedVersion: ctx.version,
    availableVersion: ctx.version,
    availableVersions: [ctx.version],
    updateAvailable: false,
    state: "upToDate",
    lastChecked: sec(ctx) - 5 * 3600,
    signatureVerified: true,
    signerKeyId: "14647e6bee9674ba",
    lastCheck: null,
    daemonVersion: ctx.version,
    errors: [],
    upgrade: null,
    upgradeLog: [],
  }),
  "/api/v1/system/maintenance": { scheduledReboot: { enabled: true, time: "04:30", days: ["sun"] }, alerts: { smtpConfigured: false, recipient: "" } },
  "/api/v1/security/tokens": (ctx) => ({
    tokens: empty(ctx)
      ? []
      : [
          { id: "7f3a90c1d2e4b586", name: "grafana-scrape", kind: "read", createdAt: sec(ctx) - 41 * 86400, expiresAt: null, expired: false, lastUsedAt: sec(ctx) - 18, lastUsedIp: "192.168.225.20" },
          { id: "c2107be49a3f61d8", name: "home-assistant", kind: "rw", createdAt: sec(ctx) - 9 * 86400, expiresAt: sec(ctx) + 81 * 86400, expired: false, lastUsedAt: sec(ctx) - 7200, lastUsedIp: "192.168.225.34" },
        ],
  }),
};
