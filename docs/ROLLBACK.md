# Rolling Back a CellCore Release

CellCore provides three verified paths back to the previous **`N-1`** release across OpenWrt (`procd`) and Yocto OpenLinux (`systemd` / `SysVinit`) modems:

1. **Verified `N-1` downgrade from the signed feed** (when `cellcored` and WAN/LAN feed access are reachable).
2. **Signed universal `.tar.gz` bundle rollback** (`cellctl upgrade --bundle`, works offline on both OpenWrt and Yocto Linux without `opkg`).
3. **Manual rescue install over SSH or USB ADB** (when the daemon itself is unreachable).

---

## 1. Automatic 5-Probe Health Gate Rollback During Upgrades

Every self-upgrade (`cellctl upgrade --yes`, `cellctl upgrade --bundle ... --yes`, or **Vault & OS › Signed OTA**) runs in a detached session holding `/tmp/cellcore/ota.lock`. After installing the new binary and restarting the service, the upgrader runs a **5-probe post-upgrade health gate** verifying daemon IPC responsiveness, expected running version, HTTP/TLS listener liveness, QRTR/HAL attachment, and absence of crash-loop exits (`heldForUpgrade` suppresses safe mode during the gate).

If any probe fails, the upgrader automatically restores the staged rescue artifact from `/etc/cellcore-rescue/` (`cellcore-bundle.tar.gz` / `cellcore.ipk`), re-verifies the restored daemon, and records `rollback: "ok"` in `/tmp/cellcore/ota-upgrade.json`.

---

## 2. Verified `N-1` Rollback Through the Signed Feed

`scripts/release.sh build` retains the previous **`N-1`** release alongside the current release in `feed/Packages` (`build_feed.py --keep-previous sdxpinn-cellcore --bundle ...`).

The exact same cryptographic checks as a forward upgrade apply:
- `Packages.sig` (and `manifest.json.sig` for universal bundles) is verified against the Ed25519 public key (`14647e6bee9674ba`) compiled into `cellcored`.
- The package/bundle SHA-256 is verified against the signed index before unpacking.
- The 5-probe post-install health gate runs after restart.

```sh
# List offered versions in the signed feed (current + retained N-1):
cellctl upgrade --check

# Verified downgrade to the N-1 release:
cellctl upgrade --yes --allow-downgrade --version <N-1-version>
```

In the web console (**Vault & OS › Signed OTA**, `#/appliance`), select the `N-1` version in the `InspectorSheet` drawer and confirm with the typed phrase `DOWNGRADE` (`POST /api/v1/system/ota` with `{"action":"upgrade","version":"<N-1>","allowDowngrade":true,"confirm":"DOWNGRADE"}`; strictly browser-session-only).

---

## 3. Offline Universal Bundle Rollback (`cellctl upgrade --bundle`)

Every appliance stages its verified rescue bundle at `/etc/cellcore-rescue/cellcore-bundle.tar.gz` (or you can push any signed `cellcore-<ver>-aarch64-musl.tar.gz` to `/tmp/` over `scp` or `adb push`). Because `build_bundle.py` embeds a detached `usign` Ed25519 signature (`manifest.json.sig`) inside the POSIX USTAR archive, `cellctl` verifies every file's SHA-256 and binary digest offline without `opkg`, `ar`, or network access:

```sh
# Roll back directly from the on-device rescue bundle (OpenWrt procd, Yocto systemd, or SysVinit):
cellctl upgrade --bundle /etc/cellcore-rescue/cellcore-bundle.tar.gz --yes --allow-downgrade

# Or from a staged signed release bundle pushed to /tmp:
cellctl upgrade --bundle /tmp/cellcore-5.1.0-1-aarch64-musl.tar.gz --yes --allow-downgrade
```

---

## 4. Manual Break-Glass Recovery (No Running Daemon Required)

If `cellcored` cannot start and you need to restore manually over SSH or `adb shell`:

1. **Confirm or clear any pending trial state** if reverting across major schema boundaries:
   ```sh
   rm -f /etc/cellcore/pending-revert.json
   ```
2. **On `opkg`-based OpenWrt modems** (using the SHA-256-verified rescue `.ipk`):
   ```sh
   sha256sum /etc/cellcore-rescue/cellcore.ipk
   opkg install --force-downgrade /etc/cellcore-rescue/cellcore.ipk
   /etc/init.d/cellcored restart
   cellctl verify --expect-wan 1
   ```
3. **On Yocto OpenLinux (`systemd` or `SysVinit`) or `opkg`-free modems** (using the signed rescue bundle):
   ```sh
   tar -xzf /etc/cellcore-rescue/cellcore-bundle.tar.gz -C /tmp/rescue-verify manifest.json manifest.json.sig
   usign -V -m /tmp/rescue-verify/manifest.json -x /tmp/rescue-verify/manifest.json.sig -p /etc/cellcore/usign.pub
   tar -xzf /etc/cellcore-rescue/cellcore-bundle.tar.gz --exclude='manifest.json*' -C /
   systemctl restart cellcored 2>/dev/null || /etc/init.d/cellcored restart 2>/dev/null || /etc/init.d/S99cellcored restart
   cellctl verify
   ```

All `/etc/cellcore/*.json` stores use resilient `load_json_or_default` / forward-compatible defaults (strict `deny_unknown_fields` is enforced only on untrusted HTTP request payloads, never on persisted disk state), so downgrading to `N-1` preserves tokens, ACME certificates, TLS keys, SIM profiles, firewall rules, WireGuard/WARP configs, and usage history without panicking.
