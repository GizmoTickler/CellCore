# CellCore

<div align="center">
  <h3>Vendor-neutral static Rust cellular carrier-edge appliance (<code>cellcored</code>) &amp; React 19 Orbital Glass Studio v2 SPA</h3>
  <p>Zero-OpenWrt, LuCI-free single-binary <code>aarch64-unknown-linux-musl</code> daemon (<code>&lt;= 6 MiB</code> working memory, <code>&lt;= 12 MiB</code> binary) and <code>.br</code>-only web console (<code>&lt;= 640 KiB</code> flash) built and hardware-verified for <strong>Quectel <code>RM551E-GL</code></strong> (Qualcomm <strong>SDX75</strong> OpenWrt), with experimental HAL scaffolding for other QMI/Linux modems.</p>
</div>

---

## Architecture & Silicon Capabilities

**CellCore** replaces legacy shell CGIs, LuCI/uhttpd/rpcd stacks, `socat` AT bridges, `fw4`/`uci` forks, and external VPN/CLAT/eSIM helpers with a single static `aarch64-unknown-linux-musl` Rust daemon (`/usr/sbin/cellcored`) and a precompressed `.br`-only React 19 + TypeScript + Tailwind CSS v4 SPA:

- **Zero-OpenWrt & Zero-LuCI Pure-Rust Substrate:**
  - Direct `AF_QIPCRTR` QMI (`DMS`, `NAS`, `UIM`, `WDA`, `WDS`, `PDC`, `LOC`, `WMS`, `VOICE`) and `AF_NETLINK` (`RTNETLINK` + `NETLINK_GENERIC`) control plane.
  - Self-contained atomic `table inet cellcore` nftables firewall, NAT masquerade, WAN default-deny guard (`wan-mgmt-lock`), port forwards/DMZ, and downward-only IPv4/IPv6 TCP MSS clamping (`nft -c -f -` preflight before atomic commit).
  - Embedded RFC 2131 DHCPv4 server + Dynamic-MAC `/32` IP Passthrough (`IPPT`) engine with diff-only Netlink reconciliation.
  - Atomic `0600` `/etc/cellcore/*.json` stores with one-time legacy `/etc/config/*` migration and automatic stop/disable of legacy `uhttpd`/`rpcd`/`ttyd`/`fw4` while preserving USB `adbd`/`ffs.adb`, Qualcomm `ffs.diag`/`diag-router`, and `ping`/`traceroute`/`nslookup` diagnostics.
- **5G Rel-17/18 Carrier Aggregation (`4CC + 2CC UL-CA`) & Proactive PHY Capacity Engine:**
  - Native `QMI_NAS` (`0x0031`, `0x0043`, `0x005A`, `0x006C`/`0x0051`, `0x00AC`, `0x00D2`, `0x0133`) paired with an event-driven `ModemVendorHal` (`~0` idle AT commands when QRTR is fresh across Quectel and Fibocom silicon).
  - Models estimated SINR/CQI + 4×4 MIMO RF channel ceilings (`isEstimate` + `ceilingConfidence`), fans out change-driven pre-congestion and `>= 10%` ceiling shifts over SSE (`/api/v1/dataplane/phy-capacity/stream`), exposes a cellular-bound 2-stage `rrc-wake` probe, and reports verified `IPAv5.5` hardware offload posture (`ipa_active` / `ipa_dma_ready` / `sw_flowtable` / `sw_routed`).
- **SDX75 Silicon & Carrier-Edge Unlocks (Minimal System Utilities: `curl`, `openssl`, `nft`, `ip`):**
  - **GSMA SGP.22 v2.x eSIM LPAd:** Pure-Rust `QMI_UIM` APDU transport, `ES9+` SM-DP+ profile download, and `ES10a/b/c` local profile enable/disable/delete/nickname management.
  - **Built-in GNSS, Push SMS & USSD:** `QMI_LOC` multi-constellation GNSS (GPS/GLONASS/Galileo/BeiDou + smart `ANT_GNSS` auto-probe), `QMI_WMS` push SMS (GSM-7/UCS-2 multipart encode/decode), and `QMI_VOICE` USSD sessions.
  - **Carrier Edge Data Plane:** Zero-fork `AF_NETLINK` PHY-coupled UL Smart Queue (`cake` / `TBF + fq_codel`), `/dev/net/tun` stateless `464XLAT` CLAT (RFC 7915/8781/7050 + `AF_PACKET` classic BPF RX), RFC 7278 IPv6 `/64` SLAAC/proxy-NDP LAN relay (with RFC 9096 prefix deprecation), and Multi-PDN `802.1Q` VLAN slicing (`QMAPv5` secondary `QMI_WDS` sessions).
  - **Kernel Tunnels & I/O:** Pure-Rust `NETLINK_GENERIC` kernel WireGuard (`wg0..wg3` + Cloudflare WARP with IPv6 leak-block + pure-TS SVG QR export), ConfigFS USB3 GSI personality switcher (`gsi.ecm` / `gsi.mbim` / `gsi.rndis` preserving `ffs.adb` + `ffs.diag`), and `2.5G/5G/10GbE` Multi-Gig `ethtool` negotiation.
- **Orbital Glass Studio v2 & First-Boot Setup Wizard (`docs/DESIGN.md`):**
  - 6-tab Studio (`Flight Deck`, `RF Studio`, `Antenna Aim`, `Dataplane & Edge`, `Mesh & Zero Trust`, `Vault & OS`) across Obsidian Dark (`#07090E`), Ceramic Quartz Light (`#F3F5F9`), and `21:1` Rooftop Sunlight (`[data-sunlight="1"]`) themes.
  - Zero-scroll `390×844` iOS Rooftop Aim Cockpit (WebAudio SINR pitch tone, haptics, magnetometer compass, WGS-84 Sightline + Timing Advance ring, 4-Port `JackMapper`), and a 4-step vendor-neutral First-Boot Setup Wizard.
  - HTTP/2 TLS 1.3 (`rustls` + `ring`, ECDSA P-384 default) + built-in RFC 8555 ACME (**Google Trust Services EAB**, **Let's Encrypt**, **ZeroSSL**, Custom CA; **10 DNS-01 providers** incl. **ZoneCore**, Cloudflare, Route 53, DigitalOcean, Hetzner, Porkbun, DuckDNS, deSEC, RFC 2136 TSIG, Webhook, plus SSRF-guarded **HTTP-01**), scoped `read`/`rw` Bearer API tokens, optional RFC 6238 **TOTP step-up MFA**, and 3-sink Notifications (`Webhook`, `ntfy`, `SMTP`).
- **Universal Signed OTA & 28-Domain `cellctl --json` CLI:**
  - Ed25519 `usign`-signed `.ipk` feed (`sdxpinn-cellcore_<ver>_sdxpinn.ipk`) and standalone POSIX USTAR `cellcore-<ver>-aarch64-musl.tar.gz` bundle (shipping `procd`, `systemd`, and `SysVinit` templates) installed via `cellctl upgrade` or `cellctl upgrade --bundle` with a 5-probe post-upgrade health gate and automatic `N-1` rollback.
  - Multi-call symlinks (`/usr/bin/cellctl`, `/usr/bin/menu`, `/usr/sbin/r10-modem-ctl`, `/usr/sbin/modem-ctl`, `/usr/bin/quecctl`) exposing 28 `--json`-capable operational domains plus zero-AT-overhead Prometheus `/api/v1/metrics`.

---

## Quick Install (SDX75 / X72 / X65)

### Brand-New Out-of-the-Box Modem (Clean-Room Reversible Bootstrap)

```bash
# Dry-run preflight first (no changes written)
./bootstrap.sh --adb --auto-overlay --dry-run

# Full bootstrap over USB ADB (installs reversible Rust overlay, SSH key, signed feed & CellCore)
./bootstrap.sh --adb --auto-overlay --ssh-key ~/.ssh/id_ed25519.pub

# 1-command reversible rollback back to stock factory rootfs
./bootstrap.sh --adb --revert --purge
```

See **[`docs/BOOTSTRAP.md`](docs/BOOTSTRAP.md)** for out-of-the-box provisioning, offline `--ipk` / universal `--bundle` installs, and **[`docs/FLASHING.md`](docs/FLASHING.md)** for clean-room USB & Zero-USB A/B firmware flashing.

### Modem With Existing Writable Rootfs / Overlay

Download the installer, verify its SHA-256 checksum, then run it. Do not pipe it into a shell.

```sh
curl -fsSLo /tmp/install.sh https://raw.githubusercontent.com/GizmoTickler/CellCore/main/install.sh
echo "a1271d13c9a905988c358dfe725d4f40282dd525f6ed5c27f8278b0a67ec2ecc  install.sh" | (cd /tmp && sha256sum -c -) && sh /tmp/install.sh
```

The SHA-256 above is that of `install.sh` in this commit (CI fails when they differ); each release's notes carry the same value. To install a specific release, replace `main` in the URL with its tag (e.g. `v7.0.0-1`) and use the hash from that release's notes.

> **External network calls:** Built-in speed tests contact Cloudflare/M-Lab endpoints on demand, Tower Finder queries `opencellid.org` / `beacondb.net` with serving cell IDs when invoked, the Antenna Aim page downloads 32 KB a second from `speed.cloudflare.com` while it is open (about 115 MB an hour; switch it off under "Marks & Radio Details"), and the signed-feed OTA checker polls the configured feed manifest every 6 hours. See [`docs/API.md`](docs/API.md) for the HTTP API contract and stability policy.

`install.sh` trusts nothing it downloads. On `opkg` targets it writes the embedded CellCore feed public key, turns on `option check_signature`, verifies `Packages.sig` with `usign`, installs the exact SHA-256-pinned `.ipk`, waits for `cellcored` to report healthy, and stages the rescue copy under `/etc/cellcore-rescue/`. On Yocto OpenLinux (`systemd` / `SysVinit`) targets without `opkg`, use the signed universal bundle (`cellcore-<ver>-aarch64-musl.tar.gz`) via `install.sh` or `cellctl upgrade --bundle`: the archive must hold exactly the files and symlinks its signed `manifest.json` lists, with matching SHA-256 hashes, and a downloaded bundle must be the version the signed index offers. Without `usign`, `install.sh --bundle` needs `CELLCORE_BUNDLE_SHA256` set to the hash of the bundle file.

- **Feed key id (fingerprint):** `14647e6bee9674ba`
- **Public key:** `RWQUZH5r7pZ0ulLC3JfaotxtUoYnUmTrN5IzN8RmZXI1xGURn1z+EKfl`

The same Ed25519 key is compiled into `cellcored`: `.ipk` feed upgrades, universal `.tar.gz` bundles (`manifest.json.sig`), and optional `tailscale-tiny`/`wgcf` packages are accepted only when signed by it.

To configure the `opkg` feed manually instead:

```sh
grep -q '^option check_signature$' /etc/opkg.conf || echo 'option check_signature' >> /etc/opkg.conf
printf 'untrusted comment: CellCore SDXPINN opkg feed\nRWQUZH5r7pZ0ulLC3JfaotxtUoYnUmTrN5IzN8RmZXI1xGURn1z+EKfl\n' > /etc/opkg/keys/14647e6bee9674ba
echo 'src/gz CellCore-repo https://raw.githubusercontent.com/GizmoTickler/CellCore/main/feed' >> /etc/opkg/customfeeds.conf
opkg update && opkg install sdxpinn-cellcore && cellctl verify
```

Existing `sdxpinn-quecmanager-beta` or pre-v5 UCI installations migrate once automatically on install: `/etc/quecmanager/*` and legacy `/etc/config/{quecmanager,quecprofiles,cellcore,cellprofiles,network,firewall}` import into atomic `0600` `/etc/cellcore/*.json` stores while preserving API tokens, Tower Finder pins, dataplane settings, SIM profiles, and usage history.

---

## Development & Release

```bash
# Rust unit tests & lint (versions come from the committed Cargo.lock)
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings

# Static aarch64-musl daemon
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored

# Frontend typecheck, parity audit & .br-only production build
npm ci && npm test && npm run build && node scripts/audit-parity.mjs

# Script & feed/bundle tests (offline; no modem, no network)
scripts/ci/check-shell.sh && scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
python3 scripts/tests/test_feed_tools.py
bash scripts/tests/test-release.sh && bash scripts/tests/test-install.sh && bash scripts/tests/test-flash-and-bootstrap.sh
```

A release builds and signs both `sdxpinn-cellcore_<ver>_sdxpinn.ipk` and `cellcore-<ver>-aarch64-musl.tar.gz` once, publishes to the **staging** feed, verifies on the QA modem, and only then publishes to **production** (`main/feed`):

```bash
scripts/release.sh build   7.0.0-1          # tests, audits, cross build, .ipk + .tar.gz, sign, local commit
scripts/release.sh publish staging 7.0.0-1  # push to staging branch, wait for signed feed URL
scripts/release.sh deploy  staging 7.0.0-1  # upgrade QA modem, wait for 5-probe health verification
scripts/release.sh publish production 7.0.0-1
scripts/release.sh deploy  production 7.0.0-1
```

See **[`docs/RELEASING.md`](docs/RELEASING.md)** for release gates and GitHub Release publishing, and **[`feed/PROVENANCE.md`](feed/PROVENANCE.md)** for signing provenance.

### Useful `cellctl` commands on the modem

```sh
cellctl status                                           # one-screen RF, bearer & silicon summary (--json supported across 28 domains)
cellctl phy-capacity --json                              # live DL/UL PHY ceiling, pre-congestion & IPAv5.5 offload posture
cellctl esim list --json                                 # GSMA SGP.22 eUICC profiles over QMI_UIM
cellctl esim notifications                               # deliver waiting carrier notices
cellctl wg --json                                        # kernel WireGuard wg0..wg3 tunnel status via NETLINK_GENERIC
cellctl verify --expect-version 7.0.0-1 --expect-wan 1   # daemon answers healthy on expected version with active WAN
cellctl upgrade --check                                  # verify signed feed, show offered .ipk / bundle versions
cellctl upgrade --yes                                    # health-gated upgrade (auto-rolls back on probe failure)
cellctl upgrade --bundle /tmp/cellcore-7.0.0-1-aarch64-musl.tar.gz --yes
cellctl upgrade --yes --allow-downgrade --version <N-1>  # verified downgrade to retained N-1 release
```

---

## Documentation Map

- **[`docs/DESIGN.md`](docs/DESIGN.md)** — Orbital Glass Studio v2 design tokens, 6-tab Omnibar architecture, zero-modal drawers, and parity gates.
- **[`docs/DATAPLANE.md`](docs/DATAPLANE.md)** — Native QRTR/QMI + Netlink supervisor, `table inet cellcore` nftables, DHCPv4/IPPT, PHY capacity SSE, UL shaper, 464XLAT CLAT, IPv6 `/64` relay, and Multi-PDN VLAN slicing.
- **[`docs/TLS.md`](docs/TLS.md)** — HTTP/2 TLS 1.3 (`ring`, ECDSA P-384), ACME issuers (Google Trust Services EAB, Let's Encrypt, ZeroSSL), 10 DNS-01 providers (incl. ZoneCore), and HTTP-01 SSRF protection.
- **[`docs/API_TOKENS.md`](docs/API_TOKENS.md)** — Default-deny `read`/`rw` Bearer tokens, `SESSION_ONLY` / `SESSION_ONLY_MUTATE` boundaries, and RFC 6238 TOTP step-up MFA.
- **[`docs/SAFETY.md`](docs/SAFETY.md)** — Keep-or-revert radio trials, crash-loop safe mode, first-run Setup Wizard marker, and WAN input default-deny guard.
- **[`docs/WARP.md`](docs/WARP.md)** — Pure-Rust `NETLINK_GENERIC` kernel WireGuard (`wg0..wg3`), Cloudflare WARP (with IPv6 leak-block & fail-back), Tailscale, and `cloudflared`.
- **[`docs/BOOTSTRAP.md`](docs/BOOTSTRAP.md)** & **[`docs/FLASHING.md`](docs/FLASHING.md)** — Clean-room out-of-the-box overlay bootstrap, USB QFirehose + EFS/NV 550 protection, and Zero-USB A/B slot flashing.
- **[`docs/RELEASING.md`](docs/RELEASING.md)** & **[`docs/ROLLBACK.md`](docs/ROLLBACK.md)** — Staging-gated signed `.ipk` + `.tar.gz` release pipeline and verified `N-1` rollback.
- **[`docs/route10-metrics.md`](docs/route10-metrics.md)** — Upstream router Prometheus scrape & failover-role hint integration via `r10-modem-ctl`.

---

## License & Acknowledgments

Released under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`). What the speed test shares with third parties is described in [PRIVACY.md](PRIVACY.md). Clean-room Rust + TypeScript implementation inspired by concepts from `QuecManager-JS` (Copyright 2024 Russel Yasol, MIT License) and the Qualcomm SDX75 Linux modem community.
