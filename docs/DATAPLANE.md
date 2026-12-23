# CellCore Native Rust Data Plane

CellCore embeds a zero-OpenWrt, vendor-neutral pure-Rust `AF_QIPCRTR` QMI + `AF_NETLINK` data-plane supervisor inside `cellcored` ([`crates/cellcored/src/dataplane/`](../crates/cellcored/src/dataplane/mod.rs), [`netlink.rs`](../crates/cellcored/src/netlink.rs), [`qmi/`](../crates/cellcored/src/qmi/mod.rs), [`hal/`](../crates/cellcored/src/hal/mod.rs)) paired with the **Dataplane & Edge** Studio tab (`#/network`).

All control loops communicate directly with the Linux kernel and Qualcomm DSP over sockets and `/dev/net/tun` — zero `/sbin/uci`, `fw4`, `/sbin/tc`, `/sbin/ip`, `clatd`, or `tayga` processes are spawned.

---

## Module Architecture (`crates/cellcored/src/dataplane/`)

| Module | Responsibility | Persistent Store (`0600`) |
|---|---|---|
| `mod.rs` / `qmi_loop.rs` / `config.rs` | `coexist` & `native` QRTR/QMI WDS dual-stack bearer supervisor, `rmnet_data*` MUX auto-resolution, SSR recovery, and reversible High-Throughput sysctl/RPS/XPS tuning | `/etc/cellcore/dataplane.json` |
| `firewall_nft.rs` / `nat.rs` | Self-contained atomic `table inet cellcore` nftables firewall, NAT masquerade, downward-only IPv4/IPv6 MSS clamping, `wan-mgmt-lock`, DMZ/port forwards, and `60 s` commit-confirm rollback | `/etc/cellcore/firewall.json` |
| `dnsmasq_takeover.rs` | Takes LAN DHCP over from `dnsmasq` when its configuration can be reproduced, and gives it back |
| `dhcp_lan.rs` | Diff-only `AF_NETLINK` LAN IP/static-route manager, embedded RFC 2131 DHCPv4 server (options 1/3/6/12/15/50/51/53/54/121), and Dynamic-MAC `/32` IP Passthrough (`IPPT`) engine | `/etc/cellcore/network.json` |
| `phy_capacity.rs` | Zero-AT proactive 5G Rel-17/18 PHY capacity & pre-congestion engine, `<= 100 ms` SSE stream, cellular-bound 2-stage `rrc-wake`, and verified `IPAv5.5` offload posture | In-memory (cached state) |
| `ul_shaper.rs` | Binary `NETLINK_ROUTE` (`RTM_NEWQDISC` / `RTM_DELQDISC` / `RTM_GETQDISC`) PHY-coupled adaptive Uplink Smart Queue (`cake` -> `TBF + fq_codel` fallback) | `/etc/cellcore/ul_shaper.json` |
| `clat.rs` | Stateless `/dev/net/tun` `464XLAT` CLAT (RFC 6877 / 7915 / 7050 `ipv4only.arpa`) with classic BPF `AF_PACKET` L3 IPv6 capture | `/etc/cellcore/clat.json` |
| `ipv6.rs` | RFC 7278 stateful/stateless IPv6 `/64` LAN prefix relay (SLAAC RA + proxy-NDP, zero NAT66) with RFC 9096 old-prefix deprecation RAs (`preferred_lifetime = 0`) | `/etc/cellcore/dataplane.json` |
| `multipdn.rs` | Multi-PDN 5G SA `802.1Q` VLAN slicing (up to 4 slices, `QMAPv5` secondary `QMI_WDS` sessions on `rmnet_data*`, per-slice `AF_NETLINK` `802.1Q` VLAN links & FIB tables `260..263`) | `/etc/cellcore/slices.json` |
| `ipa.rs` | Qualcomm `IPAv5.5` & IOSS debugfs telemetry, hardware IP Passthrough (`ipa ippass`), and IPv6 IDU prefix sharing (`ipa idu_ipv6_config`) | — |
| `usb_gadget.rs` | Atomic ConfigFS USB3 GSI network personality switcher (`gsi.ecm`, `gsi.mbim`, `gsi.rndis`, `ncm.0`) preserving `ffs.adb`, `ffs.diag`, and serial endpoints | `/etc/cellcore/settings.json` |
| `liveness.rs` | Cellular-bound dual-TCP session liveness probes (`5 s` active / `60 s` standby) with zombie-PDN hysteresis (`>= 3` consecutive failures spanning `30 s`/`60 s`) | — |

---

## Control Modes (`coexist` vs `native`)

| Mode | Behaviour | Vendor Daemons (`QCMAP` / `netmgrd`) |
|---|---|---|
| `coexist` (boot default) | Opens read-only `AF_QIPCRTR` QMI clients (`DMS`, `NAS`, `UIM`, `WDA`, `WDS`, `PDC`) and observes kernel links, addresses, and routes via `RTNETLINK`. | Untouched — vendor connection manager retains bearer control. |
| `native` (opt-in, `confirm: "NATIVE"`) | Stops vendor CM init scripts, keeps `/dev/ipa` and `ipacm` active, creates missing `rmnet_data*` child links on `rmnet_ipa0` via `RTM_NEWLINK` (`IFLA_RMNET_MUX_ID`), binds QMI WDS MUX ports, brings up dual-stack IPv4/IPv6 bearers (`1s -> 3s -> 10s -> 20s -> 40s -> 60s` backoff + QRTR SSR recovery), applies `table inet cellcore` before default routes, and reconciles Netlink drift every `<= 15 s`. | Stopped on entry; restarted cleanly if returned to `coexist`. |

### IPv6 on the LAN in native mode

The network gives one `/64`, which the LAN shares without NAT (RFC 7278). `cellcored` announces it on `br-lan` (RFC 4861), including the DNS servers and MTU, and answers Router Solicitations. The gateway takes `<prefix>::1` on the LAN, and the LAN route has a better metric than the same prefix on the cellular interface, so replies find their device.

- `odhcpd` is stopped and disabled while this is active; `/etc/cellcore/odhcpd-replaced` records that. Coexist mode and package removal turn it back on.
- There is no DHCPv6 server. A device that supports only DHCPv6 gets no IPv6 address.
- After installing a version older than 5.8.0 by hand, run `/etc/init.d/odhcpd enable && /etc/init.d/odhcpd start`: those versions rely on it.
- Off with "Share the IPv6 prefix with the LAN" or IP passthrough.

### Restarts and upgrades in native mode

The kernel and the IPA forward traffic without the daemon, but the modem ends a data session when the QRTR socket that started it closes. On a clean stop `cellcored` therefore starts `cellcored hold-session`, which copies those sockets and keeps them until the next daemon has opened its own session on the same call (logged as "took over the running cellular session").

- The holder lasts at most 90 seconds after the old daemon exits. After `/etc/init.d/cellcored stop` the session ends when that time is up.
- It lets go early on a deliberate disconnect, a modem restart or a changed bearer, and is not used when the package is removed.
- Not covered: daemon crashes, `kill -9`, modem resets and reboots. These reconnect as usual.

`qrtr.rs` auto-discovers the modem DSP QRTR node from advertised QMI services across Quectel and Fibocom firmware layouts (`QM_QRTR_MODEM_NODE` overrides explicitly).

---

## Atomic `table inet cellcore` Firewall & MSS Clamping (`firewall_nft.rs`)

 CellCore replaces `fw4` and legacy `/etc/config/firewall` completely across OpenWrt and Yocto Linux with a single declarative ruleset in `table inet cellcore`:

- **Two-phase atomic commit:** Every ruleset mutation is dry-run validated via `nft -c -f -` before executing an atomic `nft -f -` transaction (`delete table inet cellcore` + replacement table in one batch), ensuring zero packet-drop windows and zero half-applied chains.
- **Downward-only IPv4/IPv6 TCP MSS clamping:** `tcp flags syn / syn,rst` rules clamp `tcp option maxseg size set rt mtu` strictly downward across WAN (`rmnet_data*`, `wwan*`, `ccmni*`, `usb_rmnet*`, `clat*`) and tunnel (`wg*`, `warp*`, `tailscale0`) egress/ingress paths without inflating smaller client MSS advertisements.
- **`wan-mgmt-lock` default-deny input guard:** Unsolicited SSH, HTTP (`:80`), HTTPS (`:443`), and arbitrary TCP/UDP arrivals on cellular WAN interfaces (`rmnet*`, `wwan*`, `ccmni*`, `usb_rmnet*`, `clat*`) are dropped unconditionally while permitting established/related flows, PMTUD ICMP/ICMPv6, carrier IPv6 RA/NDP, and DHCPv6 client (`547 -> 546`) replies.
- **Hardware-aware flowtable:** Optional software `flowtable f` (`hwOffloadMode: "software"`) is emitted **only** when Qualcomm `IPAv5.5` hardware offload and IPPT are inactive, avoiding double-offload conflicts with `/dev/ipa`.
- **60-second trial rollback:** Firewall mutations accept `commitConfirm: true` (`60 s` default), automatically reverting to the prior validated `/etc/cellcore/firewall.json` snapshot unless confirmed in time.

---

## Embedded RFC 2131 DHCPv4 & Dynamic-MAC `/32` IPPT (`dhcp_lan.rs`)

- **Diff-only LAN reconciliation:** On first boot without `/etc/cellcore/network.json`, `cellcored` snapshots live `br-lan`/`eth0` IPv4 addressing, kernel static routes, and DNS servers. Subsequent reconciles apply diff-only `RTNETLINK` updates without flushing active addresses or static routes. Alongside `127.0.0.1` and `br-lan`, `cellcored` binds any `10.254.x.x/32` management loopback address on `lo` so private tunnel management reaches HTTPS in IPPT mode.
- **Replaces `dnsmasq` (`dnsmasq_takeover.rs`):** in native mode `cellcored` reads the configuration `dnsmasq` runs with, takes over its pool, lease time, domain, reservations, DNS servers and current leases, then stops and disables it (`/etc/cellcore/dnsmasq-replaced`). Anything it cannot reproduce (extra networks, PXE, custom options, local names, split DNS, own scripts, `/etc/ethers`) keeps `dnsmasq` in place; `server.dnsmasqKeptBecause` in `GET /api/v1/dataplane/lan` and the console list the reasons. Vendor scripts still start `dnsmasq` for a few seconds at boot, until `cellcored` stops it and continues with its leases. Switching the DHCP server off, or removing the package, starts `dnsmasq` again.
- **No DNS on the gateway:** devices are given the configured DNS servers, else the carrier's (leases then last at most an hour, so a change reaches them). Local `.lan` names and a shared DNS cache need `dnsmasq`.
- **Address conflicts:** an address is only offered to a new device after asking the network whether somebody else answers for it; declined addresses rest for ten minutes. Leases move with the clock when it is first set after boot.
- **Going back below 5.9.0:** older versions tell devices to use the gateway as DNS server unless DNS servers are set. Set them, or switch the DHCP server off first.
- **Native RFC 2131 DHCPv4 server:** Serves LAN pools, static MAC reservations, custom DNS, and RFC 3442 classless static routes (option 121), persisting active lease state to `/tmp/cellcore/dhcp_leases.json`.
- **Dynamic-MAC `/32` IP Passthrough (`IPPT`):** Hands the carrier's public/CGNAT IPv4 address directly to the downstream router as a `/32` lease with carrier gateway/DNS semantics, automatically learning or pinning the downstream router MAC (`ipptMac`, or `"auto"`), installing the `/32` `RT_SCOPE_LINK` host route on `br-lan`, and programming `ipa ippass` hardware offload when `/usr/bin/ipa` is available.

---

## Proactive 5G PHY Capacity & Pre-Congestion Engine (`phy_capacity.rs`)

- **True RF ceiling vs idle grants:** Computes live 3GPP TS 38.306 FR1 DL (`0.86` factor) and UL (`0.92` factor) PHY throughput ceilings (`Mbps`) from `QMI_NAS` (`0x0031`, `0x0043`, `0x005A`, `0x006C`/`0x0051`, `0x00AC`, `0x00D2`, `0x0133`) SINR/CQI, active component carriers (`4CC DL + 2CC UL-CA`), and 4×4 MIMO rank — decoupled from small RRC idle/keepalive scheduler grants (`0` extra AT commands).
- **Pre-congestion early warning & `<= 100 ms` SSE:** Detects rapid SINR collapse (`>= 6.0 dB` drop within `2 s`), uplink TX power limitation (`<= 2.0 dB` headroom), and `QMI_TMD` / sysfs thermal throttling (`>= 85 °C`), pushing updates within `<= 100 ms` (`50 ms` internal poll, `5 s` heartbeat) on `GET /api/v1/dataplane/phy-capacity/stream` whenever pre-congestion flags change or ceilings shift by `>= 10%`.
- **2-Stage Cellular-Bound `rrc-wake`:** `POST /api/v1/dataplane/rrc-wake` (`cellctl rrc-wake`) transmits two minimal 12-byte DNS-header UDP pulses bound strictly to the cellular `rmnet` interface (`+250 ms` and `+400 ms`) to transition the modem from `RRC_INACTIVE`/`IDLE` into full `4CC` `RRC_CONNECTED` state for accurate capacity and antenna measurements.
- **Truthful `IPAv5.5` offload posture:** Classifies real-time forwarding state into `ipa_active`, `ipa_dma_ready`, `sw_flowtable`, or `sw_routed` from `/sys/kernel/debug/ipa/*` and IOSS hardware packet counters, and exports 6 PHY/offload keys directly in `r10-modem-ctl status`.

---

## Carrier-Edge Engines: UL Shaper, 464XLAT CLAT, IPv6 `/64` Relay & Multi-PDN Slices

- **PHY-Coupled Adaptive UL Smart Queue (`ul_shaper.rs`, opt-in default `"off"`):** Speaks binary `NETLINK_ROUTE` (`RTM_NEWQDISC`) every `250 ms` to couple `sch_cake` (or automatic `tbf` + `fq_codel` fallback when `sch_cake` is absent from the modem kernel) to a configurable fraction of the live uplink PHY capacity ceiling, preventing RLC/PDCP bufferbloat during cellular fade events without double-shaping upstream CAKE routers when left `"off"`.
- **Stateless `464XLAT` CLAT (`clat.rs`, opt-in default `"off"`):** Runs RFC 7915 stateless IPv4↔IPv6 translation on `/dev/net/tun` (`192.0.0.2/29`) for IPv6-only cellular APNs when DSP internal CLAT is inactive. Discovers the NAT64 `/96` prefix with RFC 7050 `ipv4only.arpa` (fallback `64:ff9b::/96`) and captures return IPv6 packets via an `AF_PACKET` `SOCK_DGRAM` socket filtered in-kernel by classic BPF.
- **RFC 7278 IPv6 `/64` LAN Relay (`ipv6.rs`):** Extends the carrier's `QMI_WDS` `/64` IPv6 prefix onto `br-lan` via SLAAC Router Advertisements and proxy-NDP (plus `ipa idu_ipv6_config sharing` when IPA CLI is present) with zero NAT66. On bearer reconnect or prefix rotation, emits an immediate RFC 9096 deprecation RA (`preferred_lifetime = 0`, `valid_lifetime = 300 s`) so LAN hosts drop stale source prefixes cleanly.
- **Multi-PDN `802.1Q` VLAN Slicing (`multipdn.rs`, opt-in default `[]`):** Maps up to 4 secondary 3GPP APNs/slices (`QMAPv5` MUX sessions on `rmnet_data*` via dedicated `QMI_WDS` clients) directly to `802.1Q` VLAN subinterfaces (`eth0.<vid>` / `br-lan.<vid>`) and isolated FIB routing tables (`260..263`, rule priorities `2600+`), enabling dedicated voice/enterprise/IoT URLLC or static-IP carrier slices on one modem. A supervisor checks every 30 s (up to 5 min while the carrier refuses) and restarts what is down; slices that run are not touched. `slice_lan.rs` gives devices on the VLAN their addresses: DHCP from `subnetCidr` (NAT) or the carrier's address for one device (`ippt`), and Router Advertisements with the slice's own `/64`. NAT, passthrough and isolation are per-slice rules in `table inet cellcore`. No slice can use the mux ID of the main connection (`mainMuxId`).

---

## Reversible High-Throughput Kernel Profile & Safety Guards

Selecting `kernelTuning: "high-throughput"` snapshots baseline sysctls once and applies `fq_codel`, 16 MiB socket buffers (`8 MiB` on `<= 512 MiB` RAM boards), `tcp_mtu_probing=1`, `nf_conntrack_max=65536`, multi-core RPS/XPS masks across `eth0` and `rmnet_ipa0`/`rmnet_data0`, `performance` CPU governor, and `/sys/power/autosleep=off`. Switching back to `"default"` restores every baseline value.

Safety guards reject non-cellular WAN interfaces (`lo`, `eth0`, `br-lan`, `rmnet_ipa0`), reserved routing tables (`0`, `255`, `51820`, `51830..51833`), non-unicast IPPT MACs, and unknown JSON fields (`deny_unknown_fields`).

---

## Key Data-Plane HTTP Endpoints

| Endpoint | Method | Auth | Purpose |
|---|---|---|---|
| `/api/v1/dataplane/status` | `GET` | `read` / `rw` | Bearer config, QRTR/WDS v4/v6 state, Netlink links/routes, IPAv5.5/IOSS posture |
| `/api/v1/dataplane/config` | `POST` | `rw` | Mode (`confirm: "NATIVE"`), bearer, IPPT, DNS, IPv6 sharing, `kernelTuning` (failover-guarded) |
| `/api/v1/dataplane/profiles` | `GET` / `POST` | `rw` | The modem's own data profiles: APN, IP type, sign-in. `POST` without `index` makes a new one, without `password` keeps the stored one |
| `/api/v1/dataplane/profiles/{index}` | `DELETE` | `rw` | Delete a profile that neither the main connection nor a slice uses |
| `/api/v1/dataplane/reconnect` | `POST` | `rw` | Reconnect `all`, `ipv4`, or `ipv6` bearer immediately (failover-guarded) |
| `/api/v1/dataplane/phy-capacity` | `GET` | `read` / `rw` | Instant JSON snapshot of modeled DL/UL PHY ceiling estimate, pre-congestion flags & IPA posture |
| `/api/v1/dataplane/phy-capacity/stream` | `GET` | Session / `read` / `rw` | Change-driven shared-fanout SSE stream for upstream QoS controllers and Flight Deck |
| `/api/v1/dataplane/rrc-wake` | `POST` | `rw` | Non-disruptive 2-stage cellular-bound UDP RRC wake + carrier re-sample |
| `/api/v1/dataplane/shaper` | `GET` / `PUT` | `read` / `rw` | PHY-coupled `AF_NETLINK` UL Smart Queue (`off` / `static` / `phy_adaptive`) |
| `/api/v1/dataplane/clat` | `GET` / `PUT` | `read` / `rw` | Stateless `/dev/net/tun` `464XLAT` CLAT config, status & self-test |
| `/api/v1/dataplane/slices` | `GET` / `PUT` | `read` / `rw` | Multi-PDN `802.1Q` VLAN slice definitions & live QMI WDS session state |
| `/api/v1/dataplane/firewall` | `GET` / `PUT` | `read` / `rw` | Declarative `table inet cellcore` rules, port forwards, DMZ & `60 s` trial confirm/revert (`/confirm`, `/revert`) |
| `/api/v1/network/lan` | `GET` / `PUT` | `read` / `rw` | LAN IPv4/prefix, embedded RFC 2131 DHCPv4 server, static routes & Dynamic-MAC IPPT |
| `/api/v1/system/usb-gadget` | `GET` / `PUT` | `read` / `rw` | Atomic ConfigFS USB3 GSI personality switch (`gsi.ecm`, `gsi.mbim`, `gsi.rndis`, `ncm.0`) |
