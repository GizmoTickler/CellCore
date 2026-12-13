# Mesh & Zero Trust: Kernel WireGuard (`wg0..wg3`), Cloudflare WARP, Tailscale & `cloudflared`

CellCore's **Mesh & Zero Trust** Studio tab (`#/tunnels`, `crates/cellcored/src/vpn/`) manages four zero-OpenWrt tunnel substrates on SDX75 / X72 / X65 Linux modems without `/sbin/uci`, `netifd`, `fw4`, or `/usr/bin/wg`:

1. **Generic Dual-Stack Kernel WireGuard (`wg0..wg3`):** Pure-Rust `NETLINK_GENERIC` (`"wireguard"`) + `NETLINK_ROUTE` driver (`vpn/wg_netlink.rs`, `vpn/wireguard.rs`) with constant-time RFC 7748 X25519 keygen and pure-TypeScript client-side SVG QR export.
2. **Cloudflare WARP (Consumer & Zero Trust Teams):** Pure-Rust kernel WireGuard `warp` interface (`vpn/warp.rs`, `vpn/teams.rs`, `vpn/policy.rs`) with automatic handshake fail-back and IPv6 leak-block protection.
3. **Tailscale (`tailscale-tiny`):** Ed25519-verified feed installer and daemon supervisor (`vpn/tailscale.rs`).
4. **Cloudflare Tunnel (`cloudflared`):** SHA-256-pinned inbound Zero Trust connector (`vpn/cloudflared.rs`).

---

## 1. Pure-Rust `NETLINK_GENERIC` Kernel WireGuard (`wg0..wg3`)

`wg_netlink.rs` implements the Linux kernel `"wireguard"` Generic Netlink protocol (`WG_CMD_GET_DEVICE` / `WG_CMD_SET_DEVICE`) and `RTNETLINK` link/address/route/FIB-rule programming directly in Rust — **zero `/usr/bin/wg` or `/sbin/ip` binaries are invoked**.

- **Up to 4 independent tunnels (`wg0`..`wg3`), up to 32 peers each:** Stored `0600` in `/etc/cellcore/wireguard.json`. Private keys and preshared keys are strictly write-only (redacted on all `GET` responses and audit logs) and all mutations belong to `SESSION_ONLY_MUTATE` (browser-session-only).
- **Constant-time RFC 7748 X25519 & SVG QR export:** Keypairs are generated on-device (`POST /api/v1/vpn/wireguard/keygen`, `cellctl wg keygen --json`), and client configs render as downloadable `.conf` files or pure-TS SVG QR codes inside `InspectorSheet` with zero external libraries or network calls.
- **Disjoint routing tables & marks:**
  - Tables `51830..51833` (`wg0`..`wg3`), FIB rule priorities `1430..1469`, and `fwmark` `0x02000001..0x02000004` (disjoint from WARP's table `51820` / `0x01000000` and Tailscale's `0x00ff0000`).
  - Supports **`split`** routing (peer `AllowedIPs` installed cleanly) and **`full_tunnel`** routing (default route steered through `wgN` with RFC 1918/LAN/carrier-DNS bypass rules).
  - Downward-only IPv4/IPv6 TCP MSS clamping is applied automatically on `wg*` by `table inet cellcore`.

---

## 2. Cloudflare WARP (Consumer Free / WARP+ & Zero Trust Teams)

WARP uses the same pure-Rust `wg_netlink.rs` kernel WireGuard driver on interface `warp` (`/etc/cellcore/warp.json` + `/etc/cellcore/vpn/warp.json`, mode `0600`), eliminating OpenWrt `proto wireguard` and `wireguard-tools` dependencies.

### Routing Modes & Rule Block (`pref 1400..1415`, Table `51820`)

| Mode | Traffic Steered Into `warp` | Typed Confirmation |
|---|---|---|
| `off` | None | — |
| `modem` (`This modem only`) | Appliance-originated traffic (`iif lo`) | — |
| `lan` (`Everything`) | Appliance + forwarded LAN bridge traffic (`iif br-lan`) | `ROUTE LAN VIA WARP` |

```text
1400  fwmark 0x1000000/0x1000000 goto 1415   # WARP UDP outer packets & cellular LinkWatch probes
1401  to 10.0.0.0/8      goto 1415          # carrier DNS & management loopbacks
1402  to 172.16.0.0/12   goto 1415
1403  to 192.168.0.0/16  goto 1415          # LAN & downstream router
1404  to 100.64.0.0/10   goto 1415          # CGNAT & Tailscale tailnet
1405  to 169.254.0.0/16  goto 1415
1406  to 192.0.0.0/24    goto 1415          # 464XLAT CLAT subnet
1407  to 127.0.0.0/8     goto 1415
1408  to 224.0.0.0/3     goto 1415          # multicast / broadcast
1410  iif lo     lookup 51820
1411  iif br-lan lookup 51820                # active in "lan" ("Everything") mode only
1415  nop
```

### IPv6 Tunneling & Leak-Block Protection

When WARP policy is active (`modem` or `lan`):
- **Dual-stack WARP profile (`WarpV6RouteMode::Tunnel`):** Installs IPv6 rule exclusions (`::1/128`, `fe80::/10`, `fc00::/7`, `ff00::/8`) and routes `::/0` into table `51820` (`dev warp`).
- **IPv4-only WARP profile (`WarpV6RouteMode::LeakBlock`):** Automatically blocks unencrypted global IPv6 egress bypassing an IPv4-only WARP tunnel while keeping carrier link-local/RA/ULA connectivity intact, preventing dual-stack IPv6 egress leaks.

### Fail-Back Without Blackholing

Table `51820` holds `default dev warp` **only** while the WireGuard peer handshake (polled directly via `NETLINK_GENERIC` `WG_CMD_GET_DEVICE` every `5 s`) is fresh:
- **Peer silent `> 180 s` or link down:** `cellcored` flushes table `51820` and withdraws any leak-block rule so FIB lookup falls straight through to the native cellular bearer (zero blackhole).
- **Recovery (`< 150 s` handshake hysteresis):** Because WARP's own outer UDP packets carry `fwmark 0x01000000`, re-handshaking proceeds over cellular in the background and restores table `51820` once healthy, emitting a `vpn` event to configured notification sinks.
- **Cellular health probes stay honest:** LinkWatch ICMP, public-IP checks, `rrc-wake`, and cellular-bound speedtests bypass WARP via `fwmark 0x01000000` / `SO_BINDTODEVICE`, always measuring the underlying 5G link.

### Consumer & Zero Trust Enrollment

- **Consumer Free / WARP+:** Registers via `wgcf` (`WGCF_LICENSE_KEY` passed via environment variable, never `argv`; files forced `0600`).
- **Zero Trust (Teams):** Direct daemon registration (`vpn/teams.rs`) using either a one-time `com.cloudflare.warp://<team>.cloudflareaccess.com/auth?token=...` enrollment token or Cloudflare Access Service Token (`clientId` + `clientSecret` passed via `stdin`, never `argv`). Requires the matching Cloudflare Zero Trust device profile to use the **WireGuard** tunnel protocol.

---

## 3. Tailscale & Cloudflare Tunnel (`cloudflared`)

- **Tailscale (`tailscale-tiny`):** Verified against the built-in Ed25519 feed signature + SHA-256 before install; supports interactive login URL or ephemeral `0600` `--auth-key=file:...` enrollment, route advertisement, exit-node selection (mutually exclusive with WARP `lan` mode; typed confirmations `USE EXIT NODE`, `SHIELDS UP`, `LOG OUT TAILSCALE`).
- **Cloudflare Tunnel (`cloudflared`):** Verifies the binary against `PINNED_SHA256` (`feed/PROVENANCE.md`) and supervises inbound Zero Trust connector tokens (`0600` `/etc/cloudflared/token`, write-only).

---

## HTTP & `cellctl` Surfaces

| Endpoint / Command | Access | Notes |
|---|---|---|
| `GET /api/v1/vpn/wireguard` (`cellctl wg --json`) | `read` / `rw` | Lists `wg0..wg3` config (keys redacted) + live `NETLINK_GENERIC` peer handshakes & byte counters |
| `POST /api/v1/vpn/wireguard/keygen` (`cellctl wg keygen --json`) | Session / IPC | Constant-time RFC 7748 X25519 keypair generator |
| `POST /api/v1/vpn/wireguard`, `/{id}/toggle`, `DELETE /{id}` | Session only | Create/update/toggle/delete `wg0..wg3` tunnels & peers |
| `GET /api/v1/vpn/warp` (`cellctl tunnels warp --json`) | `read` / `rw` | WARP status, `NETLINK_GENERIC` handshake age, FIB rules, IPv6 posture & warnings |
| `POST /api/v1/vpn/warp/{register,license,teams,install,policy}` | Session only | Enrollment & routing policy (`lan` requires `ROUTE LAN VIA WARP`, failover-guarded) |
| `POST /api/v1/vpn/warp/{connection,remove}` | `rw` / Session | Bring `warp` up/down or remove (`REMOVE WARP`, failover-guarded) |
| `GET /api/v1/vpn/tailscale` (`cellctl tunnels tailscale --json`) | `read` / `rw` | Package/service state, tailnet peers, settings (`authUrl` hidden from `read` tokens) |
| `POST /api/v1/vpn/tailscale/{login,settings}` | Session only | Tailnet enrollment & `tailscale set` flags |
| `GET /api/v1/vpn/cloudflared` (`cellctl tunnels cloudflared --json`) | `read` / `rw` | Connector health & HA connection count |
| `POST /api/v1/vpn/cloudflared/{install,config}` | Session only | Verified binary install & write-only connector token |
