/**
 * The network page's endpoints with state: what a form saves is what the next read returns, in
 * the shapes the daemon answers (crates/cellcored/src: dataplane/{config,firewall_nft,dhcp_lan}.rs,
 * profiles.rs, handlers/{cellular,network}.rs, obs/api.rs, admin/netstat.rs).
 * The state starts over whenever a document is loaded with mock parameters.
 */
import { failover, usageCycle } from "./core.mjs";
import { netdiagRoutes } from "./netdiag.mjs";
import { viewRoutes } from "./views.mjs";

const GB = 1_000_000_000;
const sec = () => Math.floor(Date.now() / 1000);
const reply = (body, status = 200) => ({ status, body });
const bad = (error, status = 400) => reply({ status: "error", error }, status);

export const createDataplaneState = () => ({ scenario: null });
export const resetDataplaneState = (st) => { st.scenario = null; };

function prime(st, ctx) {
  if (st.scenario === ctx.scenario) return;
  const none = ctx.scenario === "empty";
  const profiles = viewRoutes["/api/v1/cellular/profiles"](ctx);
  Object.assign(st, {
    scenario: ctx.scenario,
    profiles: {
      ...profiles,
      status: "success",
      warnings: [],
      profiles: profiles.profiles.map((p, index) => ({
        index, name: p.name, iccid: p.iccid ?? "", imei: index === 0 ? "490154203237518" : "", apn: p.apn, pdp_type: p.pdp_type,
        lte_bands: p.lte_bands ?? "", sa_nr5g_bands: p.sa_nr5g_bands ?? "", nsa_nr5g_bands: index === 0 ? "41:77" : "", network_type: p.network_type,
        ttl: p.ttl || "0", mobile_provider: index === 0 ? "T-Mobile" : "Other", mbn_profile: index === 0 ? "Commercial-TMO" : "", paused: index === 1 ? "1" : "0",
      })),
    },
    dp: {
      ...netdiagRoutes["/api/v1/dataplane/status"](ctx).config,
      iface: "rmnet_data0", epType: 4, routeTable: 254, flowOffload: false, dmzIp: null,
    },
    network: { ...netdiagRoutes["/api/v1/network/lan"](ctx), mpdnRules: none ? [] : [{ slot: 0, apnSlot: 1, vlanId: 0, mode: "1", mac: "bc:24:11:5a:10:02", raw: "" }, { slot: 1, apnSlot: 0, vlanId: 0, mode: "0", mac: "", raw: "" }] },
    failover: failover(ctx),
    plan: { billingCycleDay: 31, quotaBytes: 100 * GB },
    alerts: { thresholdsEnabled: false, standbyFloorBytes: 209_715_200 },
    firewall: {
      enabled: true, wanDefaultDrop: true, lanSafeGuard: true, sshAllowLan: true, sshPort: 22, tcpMssClamp: true, natMasquerade: true, ipv6PrefixSharing: true, dmzIp: null, hwOffloadMode: "ipa",
      portForwards: none ? [] : [{ id: "pf-1", name: "WireGuard", enabled: true, proto: "udp", srcCidr: "203.0.113.0/24", externalPort: "51820", internalIp: "192.168.1.10", internalPort: "51820" }],
      rules: none ? [] : [{ id: "rule-1", name: "Allow ICMP", enabled: true, direction: "wan_in", proto: "icmp", srcCidr: null, dstCidr: null, dstPort: null, action: "accept" }],
    },
    fwPrevious: null,
    fwExpires: 0,
    lan: {
      lanIface: "br-lan", lanIp: "192.168.1.1", lanPrefix: 24, dnsServers: ["1.1.1.1", "9.9.9.9"],
      staticRoutes: none ? [] : [{ id: "rt-1", name: "Lab VLAN", target: "10.20.0.0/16", gateway: "192.168.1.2", interface: "br-lan", metric: null, enabled: true }],
      dhcp: {
        enabled: true, startIp: "192.168.1.100", endIp: "192.168.1.200", leaseSecs: 43200, dnsServers: ["1.1.1.1", "9.9.9.9"], domain: "lan", keepDnsmasq: false,
        reservations: none ? [] : [{ id: "res-1", mac: "aa:bb:cc:dd:ee:01", ip: "192.168.1.10", hostname: "router" }],
      },
      ippt: { enabled: false, mac: "auto", leaseSecs: 90 },
    },
    learnedMac: none ? null : "aa:bb:cc:dd:ee:03",
  });
}

const upsert = (list, item) => {
  const i = list.findIndex((x) => x.id === item.id);
  if (i >= 0) list[i] = item;
  else list.push(item);
};
const drop = (list, id) => {
  const i = list.findIndex((x) => x.id === id);
  if (i < 0) return false;
  list.splice(i, 1);
  return true;
};

function firewallRevert(st) {
  if (st.fwPrevious && st.fwExpires <= sec()) {
    st.firewall = st.fwPrevious;
    st.fwPrevious = null;
  }
  return st.fwPrevious
    ? { pending: true, expiresAt: st.fwExpires, remainingSecs: Math.max(0, st.fwExpires - sec()) }
    : { pending: false, expiresAt: null, remainingSecs: 0 };
}

function lanAnswer(st, ctx) {
  const leases = ctx.scenario === "empty" ? [] : [
    { mac: "aa:bb:cc:dd:ee:02", ip: "192.168.1.101", hostname: "workstation", expiresAt: sec() + 3600, ippt: false },
    { mac: "aa:bb:cc:dd:ee:03", ip: "100.64.0.1", hostname: "", expiresAt: sec() + 60, ippt: true },
  ];
  const { dhcp, ippt, dnsServers } = st.lan;
  const on = dhcp.enabled || ippt.enabled;
  const configured = [...new Set([...dhcp.dnsServers, ...dnsServers])];
  const server = {
    serving: on, dnsServers: !on ? [] : configured.length ? configured : ["192.0.0.30"], dnsSource: !on ? "none" : configured.length ? "configured" : "carrier",
    dnsmasqInstalled: true, dnsmasqReplaced: on, dnsmasqKeptBecause: on || dhcp.keepDnsmasq ? [] : ["custom DHCP option lan,66,192.168.1.9"], conflicts: 0,
  };
  return { status: "ok", config: st.lan, leases, server, ipptStatus: { enabled: st.lan.ippt.enabled, configuredMac: st.lan.ippt.mac, learnedMac: st.learnedMac, wanIpv4: "100.64.0.1" } };
}

function dataplaneStatus(st, ctx) {
  const base = netdiagRoutes["/api/v1/dataplane/status"](ctx);
  const down = base.snapshot.wdsV4.state !== "connected";
  return {
    status: "ok",
    config: st.dp,
    snapshot: {
      ...base.snapshot,
      mode: st.dp.mode,
      supervisorState: st.dp.mode === "native" ? "native-connected" : base.snapshot.supervisorState,
      wdsV4: down ? { state: "backoff", handle: null, pktStatus: null, runtime: null, lastError: "WDS start_network failed: call end reason 2 (no service)" } : base.snapshot.wdsV4,
      reconnectAttempts: down ? 7 : 0,
      v4Usable: down ? false : true, v6Usable: down ? null : true, v4ProbeFailures: down ? 3 : 0, v6ProbeFailures: 0,
      wdsTxDrops: 0, wdsRxDrops: 14, wdsTxOverflows: 0, wdsRxOverflows: 0,
      appliedDns: down ? [] : ["192.0.0.30"],
      warnings: ctx.scenario === "degraded" ? ["flowtable refused by the kernel; software flow offload is off"] : [],
    },
  };
}

function saveProfile(st, body) {
  if (!body.name?.trim() || !body.apn?.trim()) return bad("Profile name and APN are required");
  if (body.iccid && !/^\d{10,20}$/.test(body.iccid)) return bad("ICCID must be 10..20 digits");
  if (!["IP", "IPV6", "IPV4V6"].includes(String(body.pdpType ?? "IPV4V6").toUpperCase())) return bad("PDP type must be IP, IPV6 or IPV4V6");
  const list = st.profiles.profiles;
  if (body.index != null && !list[body.index]) return bad(`No profile at index ${body.index}`, 404);
  const index = body.index ?? list.length;
  // Like the daemon: the whole record is replaced and the profile resumes.
  list[index] = {
    index, name: body.name, iccid: body.iccid ?? "", imei: body.imei ?? "", apn: body.apn, pdp_type: body.pdpType ?? "IPV4V6",
    lte_bands: body.lteBands ?? "", sa_nr5g_bands: body.saNr5gBands ?? "", nsa_nr5g_bands: body.nsaNr5gBands ?? "",
    network_type: body.networkType ?? "LTE:NR5G", ttl: body.ttl ?? "0", mobile_provider: body.mobileProvider ?? "Other", mbn_profile: body.mbnProfile ?? "", paused: "0",
  };
  return reply({ status: "success", warnings: [] });
}

function mutateNetwork(st, b) {
  const n = st.network;
  if (b.action === "ttl") n.ttl = b.enabled ? { enabled: true, ttl: b.ttl, hl: b.hl } : { enabled: false, ttl: 0, hl: 0 };
  else if (b.action === "mtu") n.mtu = { enabled: b.enabled, value: b.enabled ? b.mtu : 1500 };
  else if (b.action === "dns") n.dns = { uciOption: b.enabled ? `6,${b.servers.join(",")}` : "", custom: b.enabled ? b.servers : null };
  else if (b.action === "eth_limit") n.ethLink = { ...n.ethLink, currentLimit: b.limit };
  else if (b.action === "mpdn_rule") {
    n.mpdnRules = n.mpdnRules.filter((r) => r.slot !== b.slot);
    if (b.mode === 1) n.mpdnRules.push({ slot: b.slot, apnSlot: 1, vlanId: b.slot ? b.slot + 1 : 0, mode: "1", mac: b.mac, raw: "" });
  } else return bad("unknown action", 422);
  return reply({ status: "success" });
}

const NETSTAT = {
  interfaces: {
    interfaces: [
      { name: "br-lan", up: true, proto: "bridge", device: "br-lan", l3Device: "br-lan", uptime: 0, ipv4: ["192.168.1.1/24"], ipv6: ["2001:db8:168d:e450::1/64", "fe80::1/64"], dns: [], actions: [], rxBytes: 81_204_337_120, txBytes: 912_044_821_100, rxPackets: 71_204_337, txPackets: 681_044_821 },
      { name: "rmnet_data0", up: true, proto: "rmnet", device: "rmnet_data0", l3Device: "rmnet_data0", uptime: 0, ipv4: ["192.0.0.2/32"], ipv6: ["2001:db8:168d:e450:792f:47fc:422d:ad6c/64"], dns: [], actions: ["down", "renew"], rxBytes: 912_044_821_100, txBytes: 81_204_337_120, rxPackets: 681_044_821, txPackets: 71_204_337 },
      { name: "rmnet_data1", up: false, proto: "rmnet", device: "rmnet_data1", l3Device: "rmnet_data1", uptime: 0, ipv4: [], ipv6: [], dns: [], actions: ["up"], rxBytes: null, txBytes: null, rxPackets: null, txPackets: null },
    ],
  },
  routes: {
    ipv4: [
      { kind: "unicast", dst: "default", via: "192.0.0.1", dev: "rmnet_data0", table: "main", proto: "static", scope: null, src: null, metric: 10, mtu: null, flags: [] },
      { kind: "unicast", dst: "192.168.1.0/24", via: null, dev: "br-lan", table: "main", proto: "kernel", scope: "link", src: "192.168.1.1", metric: null, mtu: null, flags: [] },
    ],
    ipv6: [{ kind: "unicast", dst: "2001:db8:168d:e450::/64", via: null, dev: "br-lan", table: "main", proto: "static", scope: null, src: null, metric: 256, mtu: null, flags: [] }],
    rules: ["0: from all lookup local", "32766: from all lookup main"],
  },
  neighbours: { neighbours: [{ address: "192.168.1.101", dev: "br-lan", lladdr: "aa:bb:cc:dd:ee:02", state: "REACHABLE", router: false, family: "ipv4" }, { address: "2001:db8:168d:e450::65", dev: "br-lan", lladdr: null, state: "FAILED", router: false, family: "ipv6" }] },
  connections: {
    count: 412, max: 65536, parsed: 412, truncated: false, byProto: { tcp: 231, udp: 174, icmp: 7 }, accounting: true,
    topTalkers: [{ address: "192.168.1.101", flows: 188, bytes: 1_840_000_000 }, { address: "2001:db8:168d:e450::65", flows: 41, bytes: 212_000_000 }],
    connections: [
      { family: "ipv4", proto: "tcp", state: "ESTABLISHED", ttl: 7412, src: "192.168.1.101", dst: "203.0.113.40", sport: 51514, dport: 443, replySrc: "203.0.113.40", bytes: 1_240_000_000, packets: 910_000, assured: true },
      { family: "ipv6", proto: "udp", state: null, ttl: 28, src: "2001:db8:168d:e450::65", dst: "2001:db8:53::1", sport: 40112, dport: 53, replySrc: "2001:db8:53::1", bytes: 412, packets: 2, assured: false },
    ],
  },
};

/** `{ status, body }` for a request this file answers, or null. `read` returns the JSON body. */
export async function dataplaneMock(st, req, path, ctx, read) {
  prime(st, ctx);
  const get = req.method === "GET";
  const key = `${req.method} ${path}`;
  const entry = /^\/api\/v1\/dataplane\/(firewall\/port-forwards|firewall\/rules|lan\/static-routes|lan\/reservations)(?:\/([^/]+))?$/.exec(path);
  if (entry) {
    const list = { "firewall/port-forwards": st.firewall.portForwards, "firewall/rules": st.firewall.rules, "lan/static-routes": st.lan.staticRoutes, "lan/reservations": st.lan.dhcp.reservations }[entry[1]];
    if (req.method === "POST") {
      const item = await read();
      upsert(list, item);
      return reply({ status: "ok", [{ "firewall/port-forwards": "portForward", "firewall/rules": "rule", "lan/static-routes": "route", "lan/reservations": "reservation" }[entry[1]]]: item });
    }
    const id = decodeURIComponent(entry[2] ?? "");
    return drop(list, id) ? reply({ status: "ok", deleted: id }) : bad(`unknown entry "${id}"`);
  }
  switch (key) {
    case "GET /api/v1/dataplane/firewall":
    case "PUT /api/v1/dataplane/firewall": {
      if (!get) {
        const { safeApply, revertSecs, ...config } = await read();
        if (safeApply) { st.fwPrevious = structuredClone(st.firewall); st.fwExpires = sec() + Math.min(300, Math.max(15, revertSecs ?? 60)); }
        st.firewall = config;
        return reply({ status: "ok", config, revert: firewallRevert(st) });
      }
      const revert = firewallRevert(st);
      return reply({ status: "ok", config: st.firewall, runtime: { ipptActive: st.dp.ippt, ipaOffloadActive: true, softwareFlowtableActive: false, wanIpv4: "192.0.0.2", wanIpv4Public: false }, revert });
    }
    case "POST /api/v1/dataplane/firewall/confirm": { const confirmed = Boolean(st.fwPrevious); st.fwPrevious = null; return reply({ status: "ok", confirmed }); }
    case "POST /api/v1/dataplane/firewall/revert": { const reverted = Boolean(st.fwPrevious); if (reverted) st.firewall = st.fwPrevious; st.fwPrevious = null; return reply({ status: "ok", reverted }); }
    case "GET /api/v1/dataplane/lan": return reply(lanAnswer(st, ctx));
    case "PUT /api/v1/dataplane/lan": {
      const was = st.lan.dhcp;
      st.lan = await read();
      st.lan.dhcp.keepDnsmasq = !st.lan.dhcp.enabled && (was.enabled || Boolean(was.keepDnsmasq));
      return reply({ status: "ok", config: st.lan, notes: ["added 192.168.1.1/24 on br-lan"] });
    }
    case "POST /api/v1/dataplane/lan/leases/promote": {
      const { mac, hostname } = await read();
      const lease = lanAnswer(st, ctx).leases.find((l) => l.mac === mac);
      if (!lease) return bad(`no active lease for ${mac}`);
      const reservation = { id: `res-${mac.replace(/:/g, "")}`, mac, ip: lease.ip, hostname: hostname || lease.hostname };
      upsert(st.lan.dhcp.reservations, reservation);
      return reply({ status: "ok", reservation });
    }
    case "POST /api/v1/dataplane/lan/ippt/reset-mac": { const previousMac = st.learnedMac; st.learnedMac = null; return reply({ status: "ok", previousMac }); }
    case "GET /api/v1/dataplane/status": return reply(dataplaneStatus(st, ctx));
    case "POST /api/v1/dataplane/config": {
      const { confirm, ...b } = await read();
      if (b.mode === "native" && st.dp.mode !== "native" && confirm !== "NATIVE") return reply({ status: "error", confirm: "NATIVE", error: "Switching to native mode takes direct control of the cellular data session." }, 428);
      for (const k of ["ipptMac", "dmzIp"]) if (b[k] === "") b[k] = null;
      st.dp = { ...st.dp, ...b };
      return reply(dataplaneStatus(st, ctx));
    }
    case "POST /api/v1/dataplane/reconnect": { const { family = "all" } = await read(); return ["all", "ipv4", "ipv6"].includes(family) ? reply({ status: "ok", mode: st.dp.mode, family, triggered: true }) : bad("family must be one of: all, ipv4, ipv6"); }
    case "GET /api/v1/cellular/profiles": return reply(st.profiles);
    case "POST /api/v1/cellular/profiles": return saveProfile(st, await read());
    case "DELETE /api/v1/cellular/profiles": {
      const i = Number(ctx.url.searchParams.get("index"));
      if (!st.profiles.profiles[i]) return bad(`No profile at index ${i}`, 404);
      st.profiles.profiles = st.profiles.profiles.filter((_, k) => k !== i).map((p, index) => ({ ...p, index }));
      return reply({ status: "success" });
    }
    case "POST /api/v1/cellular/profiles/pause": { const b = await read(); if (!st.profiles.profiles[b.index]) return bad(`No profile at index ${b.index}`); st.profiles.profiles[b.index].paused = b.paused ? "1" : "0"; return reply({ status: "success" }); }
    case "POST /api/v1/cellular/mbn": {
      const b = await read();
      const active = st.profiles.mbnProfiles.find((m) => m.activated);
      if ((b.action === "select" && active?.name === b.profileName) || (b.action === "autosel" && b.enabled === st.profiles.mbnAutoSel)) return reply({ status: "success", unchanged: true, pendingRevert: null });
      if (b.action === "autosel") st.profiles.mbnAutoSel = b.enabled;
      else for (const m of st.profiles.mbnProfiles) { m.selected = b.action === "select" && m.name === b.profileName; }
      return reply({ status: "success", response: "OK", restarting: true, pendingRevert: null });
    }
    case "GET /api/v1/network/lan": return reply({ ...st.network, ethSupportedSpeeds: ["100", "1000", "2500"], ethLink: { ...st.network.ethLink, supportedSpeeds: ["100", "1000", "2500"] } });
    case "POST /api/v1/network/lan": return mutateNetwork(st, await read());
    case "GET /api/v1/network/data-usage/cycle": return reply({ ...usageCycle(ctx), cycleDay: st.plan.billingCycleDay, quotaBytes: st.plan.quotaBytes, thresholds: [50, 80, 95, 100], alerts: st.alerts, standby: { ...usageCycle(ctx).standby, floorBytes: st.alerts.standbyFloorBytes } });
    case "POST /api/v1/network/data-usage": Object.assign(st.plan, await read()); return reply({ status: "success", dataUsage: st.plan });
    case "POST /api/v1/network/data-usage/alerts": Object.assign(st.alerts, await read()); return reply({ ...usageCycle(ctx), alerts: st.alerts });
    case "GET /api/v1/failover": return reply(st.failover);
    case "POST /api/v1/failover/config": Object.assign(st.failover.config, await read()); return reply(st.failover);
    case "POST /api/v1/failover/role": {
      const { role } = await read();
      st.failover.hint = role === "clear" ? null : { role, ageSecs: 0, fresh: true };
      st.failover.active = role === "active";
      return reply({ status: "ok", result: `result=ok role=${role}`, failover: st.failover });
    }
    case "POST /api/v1/failover/recovery": {
      const { action } = await read();
      return ["wan-restart", "modem-reset", "reboot"].includes(action) ? reply({ status: "ok", action, output: `result=ok action=${action}` }) : bad(`Invalid recovery action "${action}"`);
    }
    case "POST /api/v1/admin/network/interfaces/action": { const b = await read(); return b.action === "down" && b.confirm !== b.name ? reply({ status: "error", confirm: b.name, error: `Running 'down' on interface '${b.name}' can interrupt connectivity.` }, 428) : reply({ status: "ok" }); }
    default: {
      const net = /^\/api\/v1\/admin\/network\/(interfaces|routes|neighbours|connections)$/.exec(path);
      return get && net ? reply(NETSTAT[net[1]]) : null;
    }
  }
}
