# CellCore

<div align="center">
  <h3>Static Rust cellular gateway appliance (<code>cellcored</code>) &amp; React 19 dashboard for Quectel SDX75 (RM551E-GL / RM55x) modems</h3>
  <p>Zero-CGI, single-binary Rust daemon with native QRTR/QMI/Netlink data plane, Visual Tower Finder &amp; Polar Aim Radar, Prometheus observability, and a self-contained signed <code>opkg</code> feed.</p>
</div>

---

## Architecture

**CellCore** replaces legacy shell CGIs, `socat` AT bridges, `websocat` sidecars, and `sms-tool` with a single static `aarch64-unknown-linux-musl` Rust binary (`/usr/sbin/cellcored`) paired with a precompressed (Brotli + Gzip) React 19 + TypeScript + Tailwind CSS v4 SPA:

- **HTTP/2 + TLS Web & API Server (`:443` / `:80` redirect) + Native ACME:** Serves the dashboard SPA, `/api/v1/*` REST API, `/api/v1/ws` WebSocket stream, scoped Bearer API tokens, CSRF protection, structured audit log, automatic ECDSA P-256 self-signed bootstrap cert, and built-in **RFC 8555 ACME** (**Let's Encrypt**, **ZeroSSL**, **Google Public CA**, Custom CA; **HTTP-01** + **9 native DNS-01 providers** incl. Cloudflare, Route 53, DigitalOcean, Hetzner, Porkbun, DuckDNS, deSEC, RFC 2136 TSIG, Webhook) with zero-downtime TLS hot-reload.
- **Interactive AT Actor (`/dev/smd11`):** Serialized AT command multiplexer with priority preemption, latency histograms, health tracking, and automatic recovery.
- **Native Rust Data Plane (`docs/DATAPLANE.md`):**
  - `coexist` mode observes QRTR (`AF_QIPCRTR`) QMI services (`DMS`, `NAS`, `UIM`, `WDA`, `WDS`) and `RTNETLINK` alongside the vendor connection manager.
  - `native` mode manages `rmnet` child links on `rmnet_ipa0`, WDS dual-stack IPv4/IPv6 bearers, reversible `mwan3`/`fw4` NAT handoff, hardware IPAv5 IP Passthrough, post-boot `performance` CPU governor + `autosleep=off` self-heal, and `r10-modem-ctl` active-WAN reporting.
- **Visual Tower Finder & Polar Aim Radar (`Radio → Antenna Aim`):**
  - Keyless **Esri Street & Satellite** sightline map with 1:1 pixel Timing Advance distance ring, great-circle bearing vector, and ±10° target cone.
  - Phone magnetometer compass + 360° polar RSRP sweep heatmap (`10°` petals), `Keep 4×4 RX Awake` 64 KiB keep-alive burst, dual cross-pol skew tracks (`RX0/RX1`, `RX2/RX3`), per-CC DL/UL MIMO indicators, and `Open on CellMapper` / OpenCelliD / beaconDB integration.
- **Prometheus Observability (`/api/v1/metrics`):**
  - Zero-AT-overhead scrape exposing `cellcore_*` metrics (per-chain RSRP/SINR/RSRQ, serving cell, per-CC bandwidth & DL/UL MIMO layers, Timing Advance, filtered sysfs thermals, dataplane/IPA offload clock, AT latency histogram, data usage, failover state).
- **Multi-Call CLI Symlinks:**
  - `/usr/bin/cellctl` (`status`, `verify`, `upgrade`, `at`, `reconcile`, `acme`, `security`, `overlay`, `firmware-flash`, `lan`, `version`), `/usr/bin/menu` (prints the status summary), `/usr/sbin/r10-modem-ctl`, `/usr/sbin/modem-ctl` (plus `/usr/bin/quecctl` compatibility alias).

---

## Quick Install (SDX75 / SDXPINN)

### Brand-New Out-of-the-Box Modem (Clean-Room Reversible Bootstrap)
```bash
# Dry-run preflight first (no changes written)
./bootstrap.sh --adb --dry-run

# Full bootstrap over USB ADB (installs reversible Rust overlay, SSH key, signed feed & CellCore)
./bootstrap.sh --adb --ssh-key ~/.ssh/id_ed25519.pub

# 1-command reversible rollback back to stock factory rootfs
./bootstrap.sh --adb --revert --purge
```
See **[`docs/BOOTSTRAP.md`](docs/BOOTSTRAP.md)** for complete out-of-the-box instructions, offline `--ipk` installs, and rollback details.

### Modem With Existing Writable Overlay

Download the installer, check it, then run it. Do not pipe it into a shell.

```sh
curl -fsSLo /tmp/install.sh https://raw.githubusercontent.com/GizmoTickler/CellCore/main/install.sh
echo "c8071e992a02c42d7763fac73bd297e2ff1fce0c21cb9ca08432d02b13ab2556  install.sh" | (cd /tmp && sha256sum -c -) && sh /tmp/install.sh
```

The SHA-256 above is that of `install.sh` in this commit (CI fails when they differ); each release's
notes carry the same value. To install a specific release, replace `main` in the URL with its tag
and use the hash from that release's notes.

`install.sh` trusts nothing it downloads. It writes the CellCore feed key that is embedded in the
script, turns on opkg signature checking (`option check_signature`), verifies the feed index with
`usign` against that key (and stops if `usign` is missing), then installs exactly the `.ipk` whose
SHA-256 the verified index records, waits for the daemon to report the installed version, and
keeps that package under `/etc/cellcore-rescue/` for rollbacks. A failed `opkg update` (another
configured feed is unreachable or unsigned) is reported and does not stop the install, because the
package is already pinned by the verified index.

- **Feed key id (fingerprint):** `14647e6bee9674ba`
- **Public key:** `RWQUZH5r7pZ0ulLC3JfaotxtUoYnUmTrN5IzN8RmZXI1xGURn1z+EKfl`

The same key is compiled into `cellcored`: updates, and the optional Tailscale/WARP packages from
this feed, are accepted only when the index they come from is signed by it.

To add the feed by hand instead, make sure signature checking is on and the key is in place first:

```sh
grep -q '^option check_signature$' /etc/opkg.conf || echo 'option check_signature' >> /etc/opkg.conf
printf 'untrusted comment: CellCore SDXPINN opkg feed\nRWQUZH5r7pZ0ulLC3JfaotxtUoYnUmTrN5IzN8RmZXI1xGURn1z+EKfl\n' > /etc/opkg/keys/14647e6bee9674ba
echo 'src/gz CellCore-repo https://raw.githubusercontent.com/GizmoTickler/CellCore/main/feed' >> /etc/opkg/customfeeds.conf
opkg update && opkg install sdxpinn-cellcore && cellctl verify
```

Existing `sdxpinn-quecmanager-beta` installations migrate automatically on install: `/etc/quecmanager/*` → `/etc/cellcore/`, `/etc/config/quecmanager` → `/etc/config/cellcore`, and `/etc/config/quecprofiles` → `/etc/config/cellprofiles` (preserving API tokens, Tower Finder home/key/pins, dataplane mode, SIM profiles, and usage history).

---

## Development & Release

```bash
# Rust unit tests & lint (versions come from the committed Cargo.lock)
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings

# Static aarch64-musl daemon
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored

# Frontend typecheck + precompressed production build
npm ci && npm run build

# Script tests (offline; no modem, no network)
scripts/ci/check-shell.sh && scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
python3 scripts/tests/test_feed_tools.py
bash scripts/tests/test-release.sh && bash scripts/tests/test-install.sh && bash scripts/tests/test-flash-and-bootstrap.sh
```

A release is built and signed once, published to the **staging** feed, run on the QA modem, and
only then published to the **production** feed (`main/feed`, the URL installed devices use):

```bash
scripts/release.sh build   2.1.2-1          # tests, audits, cross build, package, sign, local commit
scripts/release.sh publish staging 2.1.2-1  # push to the staging branch, wait for the feed URL
scripts/release.sh deploy  staging 2.1.2-1  # upgrade the QA modem, wait for the new version
scripts/release.sh publish production 2.1.2-1
scripts/release.sh deploy  production 2.1.2-1
```

See **[`docs/RELEASING.md`](docs/RELEASING.md)** for what each step checks, and
**[`feed/PROVENANCE.md`](feed/PROVENANCE.md)** for the signing key, the signing tool and the
third-party packages in the feed.

### Useful `cellctl` commands on the modem

```sh
cellctl status                                   # one-screen summary
cellctl metrics --at                             # AT channel counters, latency and per-command cost (not a scrape)
cellctl verify --expect-version 2.1.2-1          # daemon answers and runs this version
cellctl upgrade --check                          # verify the signed feed, show what is offered
cellctl upgrade --yes                            # install it (health-gated, rolls back on failure)
cellctl upgrade --yes --allow-downgrade          # only way to install an older version
```

---

## License & Acknowledgments

Released under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`). What the speed test shares with third parties is described in [PRIVACY.md](PRIVACY.md). Clean-room Rust + TypeScript implementation inspired by concepts from `QuecManager-JS` (Copyright 2024 Russel Yasol, MIT License) and the SDX75 OpenWrt modem community.
