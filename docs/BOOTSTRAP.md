# Bootstrapping a Brand-New SDX75 / X72 / X65 Modem From Scratch

This guide takes a **factory-new or freshly flashed Quectel (`RM551E-GL`, `RM550V`, `RM520N-GL`) or Fibocom (`FM190W-GL`, `FG190W`, `FM160`) Qualcomm SDX75 / X72 / X65** Linux modem to a provisioned **CellCore** carrier-edge appliance — using only clean-room, cryptographically verified CellCore tooling (zero third-party rootfs patch scripts), with **preflight safety checks**, **dry-run validation**, and **1-command reversible rollback** back to stock factory firmware.

> **Need to flash firmware over USB first?** See [FLASHING.md](./FLASHING.md) for the clean-room USB flash + EFS backup/restore workflow (`scripts/flash-modem.sh`) and Zero-USB A/B flashing (`cellctl firmware-flash`) on dual-slot (`R02A02+`) modems.

---

## Why a Bootstrap Step Is Needed

Out of the box, Qualcomm SDX75 / X72 / X65 Linux firmware typically boots with:
1. **Read-only root filesystem (`ubi0:rootfs` at `/`):** Packages and binaries cannot write directly to `/usr/sbin` or `/www`.
2. **Writable persistent data partition (`/usrdata`, ~240–260 MiB):** Designed to hold persistent user state across reboots.
3. **OpenWrt (`procd`) or Yocto OpenLinux (`systemd` / `SysVinit`) userland:** With or without `opkg` and `usign`.

CellCore solves this cleanly with its built-in Rust **`cellcored overlay`** subcommand (`libc::mount` + `SYS_pivot_root` — zero third-party shell scripts) and dual signed artifacts:
- At early boot (`START=03`), `/usrdata/bin/cellcored overlay pivot` mounts a Linux `overlayfs` (`lowerdir=/`, `upperdir=/usrdata/cellcore-rootfs`, `workdir=/usrdata/cellcore-rootfs-work`) and pivots `/` cleanly while preserving the untouched factory `ubi0:rootfs` read-only at `/real_rootfs`.
- At late boot (`START=13`), `/usrdata/bin/cellcored overlay remount-rw` ensures `/` stays read-write before `cellcored` starts.
- Because factory `ubi0:rootfs` remains untouched (aside from reversible init hooks that `--revert` removes cleanly), the entire bootstrap is **100% reversible**.

---

## Cryptographic Verification Guarantees

Before writing anything to the modem, `bootstrap.sh` and `cellctl upgrade --bundle` enforce:
1. **`usign` Ed25519 signature verification** on `feed/Packages.sig` (and `manifest.json.sig` inside `cellcore-<ver>-aarch64-musl.tar.gz`) against the pinned CellCore public key (`14647e6bee9674ba`).
2. **Double SHA-256 verification** on `sdxpinn-cellcore_*.ipk` / `cellcore-*-aarch64-musl.tar.gz` — checked locally against the signed manifest, then re-verified on the modem after transfer before installation.
3. **Fail-closed `--config-bundle` inspection** — rejects absolute paths (`/etc/...`), path traversal (`..`), symlinks, hardlinks, device nodes, FIFOs, and any path outside the strict allowlist (`etc/config/`, `etc/cellcore/`, `etc/ssl/acme/`, `etc/dropbear/authorized_keys`, `etc/rc.local`, `etc/crontabs/`), plus remote SHA-256 verification before extraction.
4. **SSH MITM protection** — uses `StrictHostKeyChecking=accept-new` in `--ssh` mode.

---

## Prerequisites

- **Hardware:** Supported Quectel or Fibocom M.2/LGA modem in a USB3 or Ethernet carrier board connected via USB (for initial ADB) or Ethernet (if SSH is already reachable).
- **Workstation tools:** `adb` (Android Platform Tools) or `ssh`, `curl`, `tar`, `python3`, and `usign` (Linux x86_64 automatically uses the SHA-256-verified bundled `scripts/feed/usign_x64` when system `usign` is absent).
- **Unlocking ADB on a stock Quectel modem (if `adb devices` is empty):**
  1. Connect to the USB AT serial port (e.g. `/dev/ttyUSB2` at `115200 8N1`).
  2. Query the challenge (`AT+QADBKEY?`), unlock ADB (`AT+QADBKEY="<key>"`), enable ADB in USB composition (`AT+QCFG="usbcfg",0x2C7C,0x0125,1,1,1,1,1,1,1`), and reboot (`AT+CFUN=1,1`).
  3. Confirm root shell: `adb devices` lists `device` and `adb shell id` prints `uid=0(root)`.

---

## Step 1 — Dry-Run Preflight (Zero Changes Written)

Clone CellCore and run a non-destructive dry-run to validate all flags, `--config-bundle`, `Packages.sig`, and package SHA-256 hashes before modifying the modem:

```bash
git clone https://github.com/GizmoTickler/CellCore.git
cd CellCore

# Over USB ADB (factory-fresh modem):
./bootstrap.sh --adb --auto-overlay --dry-run

# Or over SSH (if SSH is already reachable):
./bootstrap.sh --ssh root@192.168.225.1 --dry-run
```

Confirm `arch=aarch64`, `uid=0`, and at least **32 MiB** free on `/usrdata`.

---

## Step 2 — Run the Clean-Room Bootstrap

### Basic Factory Bootstrap

```bash
# Over USB ADB (pivots clean-room overlay on factory RO rootfs & installs SSH key):
./bootstrap.sh --adb --auto-overlay --ssh-key ~/.ssh/id_ed25519.pub

# Over SSH on an already-writable rootfs:
./bootstrap.sh --ssh root@192.168.225.1 --ssh-key ~/.ssh/id_ed25519.pub
```

### Full Zero-Touch Provisioning (All Composable Flags)

```bash
# Prepare a 0600 file containing a single $6$ (SHA-512) shadow hash; yescrypt $y$ is refused:
#   openssl passwd -6 > ./root.shadow && chmod 0600 ./root.shadow

./bootstrap.sh --adb \
  --auto-overlay \
  --ssh-key ~/.ssh/id_ed25519.pub \
  --hostname modem0 \
  --lan-ip 192.168.225.1/24 \
  --at-baseline \
  --mbn Commercial-TMO \
  --lan-gw-ip 192.168.225.1 \
  --config-bundle ./modem-config-bundle.tar.gz \
  --root-shadow ./root.shadow \
  --lockdown
```

### Universal Bundle Install / Upgrade (`systemd` / `SysVinit` / Air-Gapped Targets)

On Yocto OpenLinux modems without `opkg` (or for offline air-gapped upgrades on any supported Linux modem), push the signed universal bundle `cellcore-<version>-aarch64-musl.tar.gz` and install with `cellctl upgrade --bundle` (or `install.sh`):

```sh
# Push signed bundle over SCP or ADB, then install with full Ed25519 manifest.json.sig verification:
cellctl upgrade --bundle /tmp/cellcore-5.1.0-1-aarch64-musl.tar.gz --yes
cellctl verify --expect-version 5.1.0-1
```

The universal bundle automatically detects and configures the active init supervisor (`procd`, `systemd`, or `SysVinit`) while preserving USB `adbd`/`ffs.adb` and Qualcomm `ffs.diag`/`diag-router`.

### Flag Reference (`bootstrap.sh`)

| Flag | Description |
| --- | --- |
| `--adb` / `--adb-serial <id>` | Connect over USB ADB (optionally selecting a specific serial). |
| `--ssh <user@host>` | Connect over SSH (`StrictHostKeyChecking=accept-new`). |
| `--auto-overlay` / `--stage-overlay-helper` | Early-boot `/usrdata` overlay pivot when `/` is factory read-only. |
| `--ipk <path>` | Push and install a local `sdxpinn-cellcore_<ver>_sdxpinn.ipk` offline. |
| `--ssh-key <path>` | Install SSH public key idempotently into `/etc/dropbear/authorized_keys` (`0600`). |
| `--config-bundle <tar.gz>` | Validate allowlisted `/etc` archive locally, verify SHA-256 on modem, extract, enforce `0600`/`0700` permissions, and restart `cellcored`. |
| `--lan-ip <ip[/prefix]>` | Configure LAN IPv4/prefix (defers reload until reboot in `--ssh` mode if the address changes so SSH never drops mid-run). |
| `--hostname <name>` | Validate RFC-1123 hostname and apply appliance hostname. |
| `--at-baseline` | Apply SDX75 Ethernet/5G baseline AT commands via `cellctl at`: `AT+QCFG="pcie/mode",1` and `AT+QMAPWAC=1`. |
| `--mbn <name>` | With `--at-baseline`: disables MBN AutoSel (`AT+QMBNCFG="AutoSel",0`) and selects `<name>`. |
| `--lan-gw-ip <ip>` | With `--at-baseline`: configures QMAP LAN gateway IP. |
| `--root-shadow <file>` | Read a single `$5$`/`$6$` crypt hash from a `0600` file and update `/etc/shadow` atomically without leaking to `ps` or stdout. |
| `--lockdown` | Opt-in final step: requires non-empty `authorized_keys`, disables SSH password auth, stops/disables legacy `uhttpd`/`rpcd`/`ttyd`/`fw4`, and optionally locks down `adbd.init`. |
| `--dry-run` | Validate all flags, bundles, hashes, and signatures locally without modifying the modem. |
| `--revert [--purge]` | Stage reversible rollback to stock factory `ubi0:rootfs`. |

---

## Step 3 — First Login & Setup Wizard

1. Open **`https://<lan-ip>/`** (default `https://192.168.225.1/`).
   - **Initial TLS certificate:** When no ACME certificate is present, `cellcored` generates an **ECDSA P-384 self-signed certificate** at `/etc/cellcore/tls/{cert,key}.pem`.
   - **First-Boot Setup Wizard:** Fresh installs open Orbital Glass Studio v2's 4-step vendor-neutral Setup Wizard automatically (`setupRequired: true`).
2. Verify from the shell:

```sh
cellctl overlay status
cellctl verify --expect-version 5.1.0-1
cellctl status --json
```

---

## Reversible Rollback (Return to 100% Stock Factory Rootfs)

```bash
# Disable overlay hooks & restore factory config (keeps /usrdata/cellcore-rootfs intact):
./bootstrap.sh --adb --revert

# Full factory clean (also deletes /usrdata/cellcore-rootfs and /usrdata/bin/cellcored):
./bootstrap.sh --adb --revert --purge
```

Or directly on the modem:

```sh
cellctl overlay revert --yes --purge
reboot
```
