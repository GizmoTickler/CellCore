# Flashing SDX75 Firmware — Clean-Room USB & Zero-USB A/B Guide

CellCore owns the firmware lifecycle end-to-end with **zero third-party rootfs patch scripts**:

1. **USB Bench Flasher (`scripts/flash-modem.sh`):** Linux (`x86_64` & `ARM64`) and macOS CLI for offline firmware verification, fail-closed EFS backup & Qualcomm NV 550 IMEI validation, single- or two-stage `QFirehose` flashing, EFS restore, and automatic `bootstrap.sh` provisioning.
2. **Zero-USB A/B OTA Flashing (`cellctl firmware-flash` & Vault & OS › A/B Firmware):** On modems running dual-slot A/B firmware (`R02A02+`, with `system_b` and `boot_b` partitions), stream and verify firmware updates directly to the inactive slot over SSH or HTTPS without a USB bench cable.

---

## Safety Guarantees Built Into `scripts/flash-modem.sh`

- **Fail-closed firmware verification (`verify-firmware`):** Tests zip container integrity (`unzip -tq`), parses `md5.txt` (including Windows `\` paths and CRLF line endings), verifies the MD5 of **every** listed image, and inspects `rawprogram_nand_*.xml` to classify `factory` vs `update`, partition count, `c_project_name`, and A/B dual-slot support (`ab_dual_slot=1`).
- **Fail-closed EFS/IMEI protection (`inspect-xqcn` + `backup`):** Never executes `QFirehose` without a verified `>= 1 MiB` `.xqcn` backup (plus `.tar` backup and `SHA256SUMS`, permissions `0700`/`0600`) whose Qualcomm **NV 550** 9-byte BCD IMEI passes Luhn validation and matches `--expected-imei` (when supplied).
- **Masked IMEI output by default:** Prints `•••••••••••1481` unless `--show-imei` is explicitly passed so terminal captures stay safe to share.
- **Clean-room post-flash provisioning:** Invokes CellCore's signed [`bootstrap.sh`](../bootstrap.sh) (`--adb --auto-overlay --at-baseline ...`) immediately after EFS restoration.

---

## Step 1 — Check Your Bench Workstation (`doctor`)

```bash
./scripts/flash-modem.sh doctor
```

Checks host binaries (`adb`, `QFirehose`/`qfirehose`, `qfenix`, `unzip`, `md5sum`/`md5`, `sha256sum`/`shasum`, `python3`, `usign`), USB normal/ADB/DIAG (`2c7c:*`) and Qualcomm EDL 9008 (`05c6:9008`) enumeration, active `ModemManager` conflicts (`--stop-mm`), and `qcserial` binding.

---

## Step 2 — Verify Firmware Packages Offline (`verify-firmware`)

```bash
./scripts/flash-modem.sh verify-firmware ./RM551EGL00AAR02A02M8G.zip
```

Example output:
```text
firmware_ok=1 verified_files=42 image_type=update c_project_name=RM551EGL00AAR02A02M8G partitions=58 ab_dual_slot=1 rawprogram=rawprogram_nand_p4K_b256K_update.xml
```

---

## Step 3 — Capture & Inspect EFS Backups (`backup` & `inspect-xqcn`)

```bash
./scripts/flash-modem.sh backup --out ~/modem-backups/modem0 --stop-mm

# Masked offline inspection (default):
./scripts/flash-modem.sh inspect-xqcn ~/modem-backups/modem0/efs_20261123T000000Z.xqcn

# Fail-closed check against expected IMEI:
./scripts/flash-modem.sh inspect-xqcn ~/modem-backups/modem0/efs_20261123T000000Z.xqcn \
  --expected-imei 352099001761481
```

---

## Step 4 — Dry-Run & Execute Full USB Flash + Provisioning (`flash`)

### Scenario A: Two-Stage Partition Migration (e.g. 37-partition `R01` → 58-partition A/B `R02A02`)

Always preview with `--dry-run` first:

```bash
./scripts/flash-modem.sh flash \
  --factory-zip ./RM551EGL00AAR02A01M8G_factory.zip \
  --firmware ./RM551EGL00AAR02A02M8G_update.zip \
  --backup-dir ~/modem-backups/modem0 \
  --expected-imei 352099001761481 \
  --stop-mm \
  --ssh-key ~/.ssh/id_ed25519.pub \
  --hostname modem0 \
  --lan-ip 192.168.225.1/24 \
  --mbn Commercial-TMO \
  --lan-gw-ip 192.168.225.1 \
  --config-bundle ./modem0-bundle.tar.gz \
  --root-shadow ./root.shadow \
  --lockdown \
  --dry-run
```

Remove `--dry-run` to execute: verifies both zips → captures/verifies NV 550 `.xqcn` backup → runs Stage-1 `QFirehose -e` → runs Stage-2 `QFirehose` → restores EFS via `qfenix efsrestore` and verifies live `AT+CGSN` → provisions CellCore via `bootstrap.sh`.

### Scenario B: Single-Stage USB Flash (Same Partition Layout)

```bash
./scripts/flash-modem.sh flash \
  --firmware ./RM551EGL00AAR02A02M8G_update.zip \
  --backup-dir ~/modem-backups/modem0 \
  --stop-mm \
  --ssh-key ~/.ssh/id_ed25519.pub
```

---

## Zero-USB A/B Flashing (`R02A02+` Dual-Slot Modems)

Once running dual-slot firmware (`ab_dual_slot=1`) with CellCore installed, flash future modem firmware releases over SSH (`cellctl firmware-flash`) or **Vault & OS › A/B Firmware** (`/api/v1/system/firmware-ab/*`, strictly browser-session-only) directly to the inactive slot (`_a` or `_b`) with readback verification and automatic slot rollback safety:

1. `POST /api/v1/system/firmware-ab/upload` or `.../inspect { path, scope }` returns the verified `packageSha256`. An upload may take up to 5 minutes (about 0.9 MB/s for a 250 MiB package).
2. `POST /api/v1/system/firmware-ab/flash` requires matching `sha256` plus typed confirmation `confirm: "FLASH _b"` (or `"FLASH _b WITH OVERRIDES"` when `scope: "full"` or overrides are requested; returns HTTP `428` otherwise).
3. `POST /api/v1/system/firmware-ab/switch` with `force: true` requires `confirm: "FORCE SWITCH _b"`.
4. When RFC 6238 TOTP MFA is enabled (`docs/API_TOKENS.md`), `flash` and `switch` additionally require `X-CellCore-Totp` step-up verification.

---

## Offline Validator Test Suite

```bash
./scripts/tests/test-flash-and-bootstrap.sh
```
