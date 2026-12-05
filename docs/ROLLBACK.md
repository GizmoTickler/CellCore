# Rolling back a CellCore release

There are two ways back to the previous release. Use the first one when the daemon still answers.
Use the second when it does not, or when the unit runs 2.1.1's installer (the 2.1.1 → 3.0.0 hop).

## 1. Verified rollback through the signed feed (N-1)

From 3.0.0 on, `scripts/release.sh build` keeps the previous release beside the new one in the
signed index (`build_feed.py --keep-previous sdxpinn-cellcore`). Anything older is dropped. The
3.0.0 index therefore offers `3.0.0-x` and `2.1.1-1`.

A downgrade can name any version that the verified index lists. The same checks as an upgrade
apply:

- the index is signature-verified against the key built into the daemon;
- the ipk is pinned by the SHA-256 in that index;
- the installer health gate runs, and a failed gate rolls the install back.

```sh
cellctl upgrade --check     # offered=3.0.0-1,2.1.1-1
cellctl upgrade --yes --allow-downgrade --version 2.1.1-1
```

In the console: System → OTA. Pick the older version and type `DOWNGRADE`
(`POST /api/v1/system/ota {"action":"upgrade","version":"2.1.1-1","allowDowngrade":true,"confirm":"DOWNGRADE"}`;
session only, API tokens cannot do this).

If you name a version the index does not list, or the installed version, the request is refused. A
version newer than the installed one can only be installed as an ordinary upgrade to the newest.

Two limits when the target is 2.1.1:

- 2.1.1 does not know `cellctl verify --expect-version`. The gate checks the version, but it cannot
  tell whether the daemon restarted between answers (ledger N4).
- Do the clean-up steps in section 3.

## 2. Manual abort to 2.1.1 (no daemon needed)

Use this when the 3.0.0 daemon does not answer, or the WAN is not back within 5 minutes of an
upgrade.

### Before the upgrade: stage the verified 2.1.1 ipk on the unit

On the workstation, from a checkout whose `feed/` still holds 2.1.1-1:

```sh
usign -V -m feed/Packages -x feed/Packages.sig -p feed/usign.pub      # must print OK
bash -c '. scripts/lib/release-lib.sh; rl_index_sha256 feed/Packages sdxpinn-cellcore_2.1.1-1_sdxpinn.ipk'
sha256sum feed/sdxpinn-cellcore_2.1.1-1_sdxpinn.ipk                    # must equal the line above
scp feed/sdxpinn-cellcore_2.1.1-1_sdxpinn.ipk <unit>:/root/cellcore-2.1.1-1.ipk
ssh <unit> "sha256sum /root/cellcore-2.1.1-1.ipk"                      # same value again
```

Keep the file in `/root`, which is on the overlay and survives a reboot. Write the SHA-256 in the
change record.

### Abort

If the console still answers, first confirm or cancel any pending keep-or-revert radio trial
(Cellular page banner, or `POST /api/v1/cellular/revert/cancel`). See section 3.

```sh
ssh <unit>
sha256sum /root/cellcore-2.1.1-1.ipk          # still the recorded value
opkg install --force-downgrade /root/cellcore-2.1.1-1.ipk
/etc/init.d/cellcored restart
```

Then do section 3 and check `cellctl verify --expect-wan 1` (2.1.1 has `--expect-wan`).

The opkg signature check does not apply to a local ipk file. The SHA-256 comparison above is the
verification step, so do not skip it.

## 3. What 2.1.1 does with the state 3.0.0 leaves behind

2.1.1 uses `load_json_or_default`. A file it cannot parse is renamed to `<file>.corrupt.<ts>` and
defaults are used. No persisted struct uses `deny_unknown_fields`, and no state file can make 2.1.1
panic. Fields that 3.0.0 added are ignored.

These files are read correctly:

- `settings.json`, `dataplane.json`, `acme.json` and `acme/`, the TLS pair, `obs_state.json`,
  `observability.json`, `data_usage.json`, `speedtest_history.json`, `tower_finder.json`;
- `audit/`, `ab-flash-state.json`, `fw-rollback.pending`, `usb_gadget_disabled`,
  `last_scheduled_reboot_min`;
- `/etc/cloudflared/token`, the `vpn/` files and UCI.

Two of them lose a 3.0.0 setting:

- `dataplane.json`: 2.1.1 drops the `flowOffload` field when it saves.
- The TLS key: 3.0.0 writes a P-384 key, which 2.1.1's provider loads.

These files are not read correctly, or change behaviour, and need action:

| File | What happens under 2.1.1 | Action |
|---|---|---|
| `/etc/cellcore/pending-revert.json` | 2.1.1 has no keep-or-revert. A band or cell-lock change still inside its confirm window stays applied for good. If 3.0.0 is installed again later, the stale record reverts the radio about 20 s after start. | Before the downgrade, confirm or cancel the trial. Afterwards: `rm -f /etc/cellcore/pending-revert.json` |
| `/etc/nftables.d/30-cellcore-native-forward.nft` | 2.1.1 does not know this file. fw4 keeps loading the LAN→cellular `accept_to_wan` rule on every reload, also after a switch to coexist mode. | `rm -f /etc/nftables.d/30-cellcore-native-forward.nft && fw4 reload`. 2.1.1 adds its own runtime rule in native mode. |
| `/etc/nftables.d/25-cellcore-ssh-lan.nft` | At boot, 2.1.1 rewrites it as the SSH/80/443 port guard. 3.0.0's WAN default-deny guard is gone. fw4's own input policy on the WAN zone still applies. | None. The next 3.0.x install restores it. |
| `/etc/cellcore-rescue/cellcore.ipk` (+ `cellcore.version`) | It still holds 3.0.0. If an OTA started under 2.1.1 fails, 2.1.1 "rolls back" to this file with `--force-downgrade`, without checking the version. | `cp /root/cellcore-2.1.1-1.ipk /etc/cellcore-rescue/cellcore.ipk && rm -f /etc/cellcore-rescue/cellcore.version` |
| `/etc/cellcore/api_tokens.json` | Parses, but 2.1.1's rules are much wider. An `rw` token reaches OTA, opkg, firmware, SSH keys, cron, backup and the cloudflared/WARP configuration. | Revoke `rw` tokens you do not fully trust (Security → API tokens), or accept the wider scope while on 2.1.1 |
| `/etc/cellcore/events.json` | If it holds an event kind that only 3.0.0 has (`login_throttled`, `radio_reverted`, `safe_mode`), 2.1.1 cannot parse it. The history is moved to `events.json.corrupt.<ts>` and starts empty. | Keep the `.corrupt` file if the history matters |
| `/etc/cellcore/hardened_sysctls` | 2.1.1 does not re-apply hardened sysctls at boot. They are lost after the first reboot. | Run Security → Harden again under 2.1.1 after a reboot |

These files are ignored and harmless: `setup.json`, `known-peers.json`, `no-new-privs.off`, and
`option check_signature` in `/etc/opkg.conf`, which 2.1.1 leaves on.

### Browser

3.0.0's service worker controls the console page. 2.1.1 answers `/sw.js` with the HTML page, so the
worker cannot update itself. The 3.0.x worker unregisters itself and drops its caches as soon as it
fetches a console page that is not a 3.x build. Reload once, and the 2.1.1 console loads. If a
browser still shows the 3.0 console, do a hard reload, or clear the site data in the browser's
settings.
