# Safety Nets: Keep-or-Revert Trials, Safe Mode, Setup Marker & WAN Guard

CellCore is designed for remote carrier-edge deployments where a bad RF lock, firewall edit, or crash loop could sever the only management link to the site.

## V7 coordinator migration inventory (test model, not live enforcement)

The first cohort conflicts on the same physical radio. An elapsed wait is
not a lease. The existing fallback paths remain in place until a stalled
writer can be supervised and a verified rollback can finish without a
second writer. Do not enable automatic policy writes on this basis.

In the test coordinator, admission alone permits only cancellation before
the first CFUN or SIM write. It is not proof of completion or restoration.
If a command may have started, require positive radio or slot readback
followed by reconnect quiescence. A rejected terminal report must retain
ownership. Route10 and restoration still use external acknowledgements in
this model; they have not been migrated to supervised device adapters.

Radio or slot readback does not authorize a WDS reconnect. The test
coordinator rechecks role, generation, pending restoration, cancellation
and deadline before dispatch. If refused, the owner must confirm that
no reconnect is pending before yielding. If already started, it must
instead wait for the actual worker to finish, even after timeout or
emergency preemption. Neither case grants another writer on a timer.
The native reconnect helper currently enqueues "all" and wakes the
supervisor. Its successful return is not proof of worker completion
or a healthy bearer. A live adapter still needs an action-correlated
acknowledgement from that worker.

| Existing entry point | Resource / current wait | Required boundary |
| --- | --- | --- |
| telemetry/linkwatch.rs: preferred SIM failback | SIM + WDS; defer if the 8 s radio lock wait expires | Recheck policy, SIM, generation, pending trials and serving role after locking and after presence discovery. Exclusive coordinator lease, independent slot readback and worker acknowledgement still pending. |
| telemetry/linkwatch.rs: stage 2 | CFUN + both WDS families; continues after 8 s | Before CFUN=0 may cancel; after it, restore and verify CFUN=1 before transfer. |
| telemetry/linkwatch.rs: stage 4 | SIM + both families; continues after 8 s | Confirm actual slot and reconnect before transfer. |
| ipc.rs: WAN restart / modem reset | CFUN, then native WDS or WAN; continues after 5 s | Preserve Route10 priority across the reconnect phase even after the legacy radio guard drops. |
| telemetry/cell_lock.rs and band_escape.rs | Lock / band writes with bounded waits | Require recorded prior settings and a safe restoration boundary. |
| handlers/radio.rs, handlers/cellular.rs, radio_tuning.rs, profiles.rs | Operator and profile changes, mixed lock paths | Align with revert.rs and mbn_trial.rs; do not nest admission waits inside radio or config locks. |
| dataplane/qmi_loop.rs | Native WDS session lifecycle | Observe replacement and SSR generations. A standalone WDS retry cannot overlap a SIM or CFUN mutation. |
| profiles.rs: tick_cell_lock_scheduler | Scheduled LTE/NR writes; failover check precedes radio lock | Recheck role and generation after locking. An engaged marker alone does not prove restoration after a partial batch. |
| profiles.rs: tick_scheduled_reboot | Whole-device reboot; checks uptime, slot, flash and serving role, then persists minute | Recheck role and pending work before shutdown. The persisted minute prevents replay; it is not a lease. |

Proposed order: read generation and role, request admission, release the
table mutex, acquire existing guards, then recheck before mutation.
Keep the logical lease, not the table mutex, across asynchronous work.
Pending restoration takes precedence on startup. The model does not prove
physical quiescence, persist a journal, or interrupt an in-flight AT command.
The test-only coordinator marks CFUN state uncertain before a shutdown
command and SIM state uncertain before a slot write. Neither path can
release ownership until radio-online or slot readback is acknowledged,
then reconnect work has stopped. A deadline or cancellation does not waive
either acknowledgement. Reconnect quiescence does not prove WAN health.
The current stage-two path ignores the result of CFUN restoration and drops
its guard before reconnect. Runtime migration still needs actual readbacks,
bounded escalation, restart handling, and indirect writer coverage.

---

## 1. Keep-or-Revert Trials (Radio & Firewall)

### Radio Trials (`crates/cellcored/src/revert.rs`, `mbn_trial.rs`)

Band locks, RAT mode changes, PCI/ARFCN cell locks, MBN profile switches, and PHY tuning edits can be applied **on trial**. `cellcored` persists the pre-change baseline to `/etc/cellcore/pending-revert.json` (`0600`, `partial: true`) **before** issuing the first modem write, runs the countdown inside the daemon (independent of browser connectivity), and restores the baseline automatically unless confirmed in time.

| Route | Trial Parameter |
|---|---|
| `POST /api/v1/cellular/bands` | `"commitConfirm": true` (`90 s`) or `"confirmSeconds": 15..600` |
| `POST /api/v1/cellular/mode` | Same (`modePref` / `nr5gDisableMode`) |
| `POST /api/v1/cellular/cell-lock` / `DELETE` | Same (`?commitConfirm=true` or `?confirmSeconds=N` on `DELETE`) |
| `POST /api/v1/cellular/mbn` (`select`, `deactivate`, `autosel`) | Staged trial (`restarting` -> `settling` -> `window` -> `reverting`) |
| `POST /api/v1/cellular/tuning` | Same, plus `"radioCycle": true\|false` (default `true`) |

- **Confirmation & `link_down` guard:** `POST /api/v1/cellular/revert/confirm` refuses to lock in a broken radio config while the cellular bearer is down (`HTTP 409`, `code: "link_down"`) unless `"force": true` is explicitly passed. `POST /api/v1/cellular/revert/cancel` reverts immediately (`cellctl revert --json`).
- **Relentless backoff on refused revert:** If the baseband is temporarily busy or resetting, `cellcored` retries the revert at `20 s`, `20 s`, `20 s`, `40 s`, `80 s`, `160 s`, and every `5 min` thereafter across daemon restarts until restored, superseded, or cancelled.
- **MBN & tuning stage awareness:** MBN trials never burn the confirm window while the modem is rebooting (`restarting`, up to `240 s`) or re-attaching (`settling`, up to `120 s`); the countdown begins only once `window` is reached.

### Atomic Firewall Trials (`crates/cellcored/src/dataplane/firewall_nft.rs`)

`PUT /api/v1/dataplane/firewall` accepts `commitConfirm: true` (`60 s` window). The new `table inet cellcore` ruleset is preflighted with `nft -c -f -` and loaded atomically; if `POST /api/v1/dataplane/firewall/confirm` does not arrive before deadline, `cellcored` automatically reloads the previous `/etc/cellcore/firewall.json` snapshot. Both radio and firewall trials surface in Orbital Glass Studio v2's sticky **`CommitConfirmBanner`**.

---

## 2. Crash-Loop Safe Mode (`crates/cellcored/src/safemode.rs`)

Service supervisors (`procd`, `systemd`, `SysVinit` respawn) restart `cellcored` automatically on abnormal exit. To prevent a startup path from triggering an infinite loop of network mutations, `cellcored` tracks starts in `/tmp/cellcore/start-ledger.json`. Clean shutdowns clear the ledger; **4 abnormal exits of the same version within 10 minutes** trigger **Safe Mode** on the next start:

| Active in Safe Mode | Suspended in Safe Mode |
|---|---|
| HTTPS (`:443`), WebSocket, sessions, API tokens & TOTP | Native QRTR/Netlink bearer control (hands control cleanly back to vendor CM) |
| Event-driven `ModemVendorHal` / AT actor, RF telemetry & IPC (`cellctl`, `r10-modem-ctl`) | Kernel WireGuard (`wg0..wg3`) & Cloudflare WARP policy supervisors |
| Events, 3-sink notifications & active keep-or-revert countdowns | Background ACME auto-renewal & A/B firmware slot auto-confirm |
| `table inet cellcore` WAN management input lock (`wan-mgmt-lock`) | UL Smart Queue, 464XLAT CLAT & Multi-PDN VLAN slice bring-up |

- **Inspection & exit:** `GET /api/v1/system/safe-mode` (`cellctl safe-mode --json`) reports `{ active, abnormalExits, threshold, windowSecs, heldForUpgrade }`. `POST /api/v1/system/safe-mode/exit` (or a clean service restart / reboot) exits safe mode.
- **OTA health-gate interaction (`heldForUpgrade`):** Safe mode is suppressed while a self-upgrade is inside its 5-probe post-install health gate so a crash-looping new build fails the gate deterministically and rolls back to `/etc/cellcore-rescue/`.

- **SSH in safe mode:** the built-in SSH server stays off and `dropbear` serves, so a crash caused by SSH cannot lock the owner out.

---

## 3. First-Boot Setup Wizard Marker & TOTP Step-Up Interlock

### First-Boot Setup Wizard (`/etc/cellcore/setup.json`)

`GET /api/v1/bootstrap` and authenticated `GET /api/v1/auth/status` expose `setupRequired`:
- Fresh installations write `pending`, launching Orbital Glass Studio v2's **4-step vendor-neutral First-Boot Setup Wizard** (root credential check, SIM/APN/dataplane posture, LAN/IPPT & firewall verification, TLS/management summary).
- Upgrades on appliances that already hold `/etc/cellcore/*.json` state write `complete` automatically so existing gateways are never interrupted.
- `POST /api/v1/system/setup/complete` (optional `{ "skipped": true }`) marks completion; `DELETE /api/v1/system/setup/complete` re-arms the wizard (browser-session-only).

### Step-Up MFA & Typed Phrase Interlocks

- Destructive operations require explicit typed phrases (`HTTP 428` `confirm` contract rendered inside `InspectorSheet`, never hardcoded client constants).
- When RFC 6238 TOTP MFA is enabled (`docs/API_TOKENS.md`), `POST /api/v1/modem/imei`, `POST /api/v1/modem/at`, `POST /api/v1/system/firmware-ab/{flash,switch}`, `POST /api/v1/system/ota`, and the routes that grant root or remote access (listed there) additionally require `X-CellCore-Totp` step-up verification.

---

## 4. Cellular WAN Input Guard (`wan-mgmt-lock`, Default Deny)

`cellcored` enforces default-deny WAN input protection directly inside its self-contained `table inet cellcore` nftables firewall (`firewall_nft.rs`) — across both OpenWrt and Yocto Linux, in normal and safe mode, with zero `fw4` dependency (and supplemented at early boot by `dropbear-lan-watchdog` where installed).

On cellular WAN interfaces (`rmnet*`, `wwan*`, `ccmni*`, `usb_rmnet*`, `clat*`), inbound traffic directed to the appliance itself permits **only**:

| Permitted Inbound WAN Traffic | Purpose |
|---|---|
| `ct state established,related` | Return packets and related ICMP errors for appliance-initiated connections |
| ICMP `destination-unreachable`, `time-exceeded`, `parameter-problem` | IPv4 Path-MTU discovery and diagnostics |
| ICMPv6 `destination-unreachable`, `packet-too-big`, `time-exceeded`, `parameter-problem` | IPv6 Path-MTU discovery |
| ICMPv6 Router Advertisement, Neighbor Solicitation, Neighbor Advertisement | Carrier IPv6 SLAAC/NDP link operation |
| UDP `sport 547 dport 546` (IPv6) | Carrier DHCPv6 client responses |

All unsolicited inbound SSH, HTTP (`:80`), HTTPS (`:443`), ICMP echo requests, DHCPv4, and arbitrary TCP/UDP ports on cellular WAN interfaces are dropped by default unless an explicit `wan_in` rule (gateway), `wan_forward` rule (IPv6 to a LAN device) or port forward is configured in `/etc/cellcore/firewall.json`. The gateway's own SSH port, `:80` and `:443` stay closed to the internet even with such a rule. `cellctl security audit` verifies WAN default-deny posture continuously.
