# Safety nets: keep-or-revert, safe mode, first-run marker

## Keep-or-revert for radio changes

A band lock, a network-mode change or a cell lock can take the modem off the
network, and with it the only way to reach the gateway remotely. Such a change
can be applied **on trial**: the daemon remembers the setting it replaced and
puts it back unless the change is confirmed in time. The countdown runs in the
daemon, not in the browser, so it also works when the page is gone.

### Asking for a window

| Route | Field |
|---|---|
| `POST /api/v1/cellular/bands` | `"commitConfirm": true` (90 s) or `"confirmSeconds": 15..600` |
| `POST /api/v1/cellular/mode` | same; applies to `modePref` / `nr5gDisableMode` (not to SIM slot or APN) |
| `POST /api/v1/cellular/cell-lock` (with `rat`) | same |
| `DELETE /api/v1/cellular/cell-lock` | `?commitConfirm=true` or `?confirmSeconds=N` |
| `POST /api/v1/cellular/mbn` (`select`, `deactivate`, `autosel`) | same; see [MBN and tuning trials](#mbn-and-tuning-trials) |
| `POST /api/v1/cellular/tuning` | same, plus `"radioCycle": true|false` (default `true`); see below |

`confirmSeconds` wins over `commitConfirm`; `0` means no window. Without
either field the change is permanent at once, as before.

The response carries `pendingRevert` (or `null` when nothing was written):

```json
{ "status": "success", "applied": ["lte_band"],
  "pendingRevert": {
    "id": "9f3c1a2b7d4e", "what": ["bands"],
    "windowSecs": 90, "remainingSecs": 90,
    "startedAt": 1796400000, "deadlineAt": 1796400090,
    "radio": { "previous": { "lteBands": ["2","4","66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41","71"], "modePref": "AUTO", "nr5gDisableMode": 0 },
               "applied":  { "lteBands": ["66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41","71"], "modePref": "AUTO", "nr5gDisableMode": 0 },
               "partial": false },
    "cellLock": null, "attempts": 0, "lastError": "" } }
```

While the window runs, `attempts` is 0 and `remainingSecs` counts down to the
revert. Once a revert has been refused by the modem, `attempts` is above 0,
`lastError` says why, and `remainingSecs` counts down to the next attempt:
the UI should then say "restoring the previous setting, next try in N s"
instead of showing a keep-or-revert countdown. Keep and cancel still work.

### Keeping or cancelling

| Route | Effect |
|---|---|
| `GET /api/v1/cellular/revert` | `{ pendingRevert, lastRevert, defaultConfirmSecs }` |
| `POST /api/v1/cellular/revert/confirm` | keep the change; `confirmed` is `false` when nothing was pending. A confirm that arrives while the timeout revert is already writing waits for it and answers `confirmed: false` with `lastRevert.outcome: "reverted"`. While the cellular link is down (the modem answers but reports no serving cell, or a data session with no bearer connected) it answers HTTP 409 `code: "link_down"` with the `reason` and keeps nothing, unless the request has `"force": true` (or `?force=true`); the console then offers "Keep anyway". A modem that does not answer AT is not judged |
| `POST /api/v1/cellular/revert/cancel` | put the previous setting back now; 502 with `pendingRevert` still set when the modem refused (the daemon keeps trying) |

`lastRevert` is `{ id, outcome, reason, at, detail }` with `outcome` one of
`confirmed`, `reverted`, `superseded` and `reason` one of `confirm`,
`cancel`, `timeout`, `restartFailed`. (There is no `failed` outcome: a revert that fails stays
in `pendingRevert` and is retried.)

The same object is in `GET /api/v1/bootstrap` (`pendingRevert`) and is pushed
on the WebSocket as a frame with `"channel": "radio_revert"` whenever it
changes; a client that connects while a change is pending receives that frame
in its initial burst.

### Rules

- A second change inside the window joins the same trial. The countdown
  starts again, and a revert goes back to where the **first** change started.
- A radio change that does not ask for a window is refused with 409 while a
  trial is pending: confirm or cancel first.
- The revert uses the same ordered, verified write sequence as any radio
  change, so the modem never passes through a state with no usable band.
- If the radio no longer holds what the trial applied (changed from the AT
  console, by a profile, by the scheduler), the revert leaves it alone and
  records `superseded`.
- A revert the modem refuses or does not answer is never given up. It is
  tried again after 20 s, 20 s, 20 s, then 40 s, 80 s, 160 s and every 5 min
  from there on, until it succeeds, is superseded, or the change is kept or
  cancelled. The record stays on flash throughout, and a daemon restart
  starts again with the quick attempts. After the fourth failure a critical
  `radio_reverted` event (`stillTrying: true`) is emitted, once.
- A step of a revert that failed is sent again in full on the next attempt
  (`partial: true` on that part of the trial): for a cell lock that includes
  `save_ctrl` and the settings file even when the lock itself is already back.
- The trial is written to `/etc/cellcore/pending-revert.json` **before the
  first modem write** of the change, marked `partial`. If the daemon dies
  between two writes, the next start finds the record and puts the previous
  setting back, whatever in-between state the modem is in. The record is
  removed if the change is refused and rolled back, and replaced by the
  final one (`partial: false`) when the change succeeds, before the response
  is sent.
- After a daemon restart or a reboot the countdown continues from the stored
  deadline, with at least 20 s left so the page can come back; with no usable
  wall clock the whole window runs again.
- Every revert emits a `radio_reverted` event (notified by default).

### MBN and tuning trials

An MBN change and a radio tuning change can be put on trial the same way. Each
is a trial on its own: while one is pending, any other radio change (on trial
or not) is refused with 409, and an MBN or tuning change is refused while a
band or cell-lock trial is pending. `what` is `["mbn"]` or `["tuning"]`, the
trial is in `mbn` or `tuning` (`{ previous, applied, partial }`), and the
pending record carries three more fields:

- `stage`: `window` (the keep countdown runs), `restarting` (the modem is
  restarting to load the change), `settling` (waiting for the link after the
  restart or radio cycle), `reverting` (the previous MBN is selected again and
  the modem restarts to load it). Only in `window` does `remainingSecs` count
  down to a revert; in the other stages it is the most the daemon still waits.
- `unverified`: the fields that did not read back as written, and
  `verifyNote`: the same in words (or, for an MBN, what the modem loaded
  instead). A revert restores these too.
- `radioCycle`: whether the tuning change cycled the radio.

**Stages.** The keep countdown never starts while the modem is down. An MBN
trial is armed in `restarting`; it moves to `settling` once the modem answers
AT again (at least 20 s after the restart, at most 240 s; past that the
window starts anyway, so a modem that never comes back is reverted). It moves
to `window` once a fresh telemetry snapshot taken after the modem came back
reports the link up, or after 120 s. A tuning trial with `radioCycle` is
armed in `settling`; without it, straight in `window`. A daemon restart
starts a non-window stage again from that moment.

**Keep during a wait.** `POST /revert/confirm` in `restarting` or `settling`
answers 409 `code: "link_down"` (reason "the modem is restarting" or
"waiting for the link after the restart") and keeps the change only with
`force`. In `reverting` it answers 409 `code: "reverting"`; nothing can be
kept, the previous configuration is already being loaded. Cancel in
`reverting` answers 200 with `restoring: true`.

**MBN.** The daemon reads `AT+QMBNCFG="List"` and `"AutoSel"` before the
first write (the snapshot: AutoSel, selected profile, loaded profile), writes
the record, sends the command and restarts the modem (QMI DMS offline then
reset, the same path as the AT wedge recovery). A request that changes
nothing (`unchanged: true`) restarts nothing and arms no trial. If the
restart fails the change is reverted at once (`reason: "restartFailed"`,
HTTP 502). After the restart the loaded profile is compared with the request;
a mismatch is reported in `unverified` / `verifyNote`, not hidden.

The inverse is "select the profile that was *loaded* before", never "undo the
command": AutoSel back to its previous value, then `Select` of the previously
loaded profile (or `Deactivate` when none was loaded), then a second restart
only when what the modem has loaded now differs. That restart runs in stage
`reverting`; once the modem answers again the revert is complete (`reverted`)
even if it loaded something else, which is then reported in a critical
`radio_reverted` event instead of restarting the modem again in a loop. While
an MBN trial is pending the SIM-profile sync does not select an MBN.

**Tuning.** Covered fields (listed in `GET /api/v1/cellular/tuning` under
`trial.covered`): the CA, 4x4 MIMO, UL 256QAM (FR1 and FR2 as one pair), DSS,
NR-DC, C-DRX, RRC inactive and overheat-indication switches, `dataCentric`,
`ratAcqOrder`, the LTE and NR band priorities, the NR preferred-frequency
list, the NR EARFCN lock and event A3 (enabled and offset as one pair). The
daemon reads every covered field before writing (both halves of a pair),
writes them, reads them back, and with `radioCycle` cycles the radio
(`AT+CFUN=0`, `AT+CFUN=1`) so settings that apply at a reconnect are in effect
while the person decides. A write the modem refuses rolls back the fields
already written, and no trial is armed. A revert writes each previous value
again and leaves alone any field someone changed since (`superseded` if all
were).

Not covered (`trial.notCovered`), and why:

- `simSlot`: a slot switch re-reads the SIM and re-applies that SIM's profile
  (APN, bands, MBN); switching back would not undo that. It is applied at
  once, on its own; the console refuses to mix it with fields on trial.
- `sarBackoffLockZero`: a QMI SAR state the daemon cannot read back, so it
  could neither verify nor restore it. A request on trial that contains it is
  refused with 400.

The MBN AutoSel switch in the console is applied without a trial (it only
takes effect at the next restart); the API accepts it on trial, which then
restarts the modem like a `select`.

API tokens: `read` tokens may `GET /api/v1/cellular/revert`; confirm and
cancel need `rw`.

## Safe mode (crash-loop breaker)

procd restarts the daemon five seconds after any exit, without limit. When a
start-up path is itself the cause, that is an endless loop of half-applied
network changes. The daemon therefore keeps a ledger of its starts in
`/tmp/cellcore/start-ledger.json` (tmpfs). A clean shutdown clears it. When
**4 starts of the same version within 10 minutes** ended any other way, the
next start is in safe mode:

| Runs | Does not run |
|---|---|
| HTTPS, WebSocket, sessions and tokens | the native data plane (anything it left behind is handed back to the vendor connection manager) |
| the AT channel, telemetry, IPC (`cellctl`, `r10-modem-ctl`) | the WARP supervisor and its routing rules |
| events and notifications, the keep-or-revert countdown | ACME renewal, firmware slot auto-confirm |

A daemon in safe mode is an ordinary running daemon: it holds the device lock
and answers on the IPC socket, so the CLI tools work through it exactly as
usual. The breaker never waits or backs off while holding the lock.

On a gateway configured for the native data plane, safe mode behaves as a
vendor-mode gateway for as long as it lasts, whatever
`/etc/cellcore/dataplane.json` says: `r10-modem-ctl status` reports the WAN
from the vendor connection manager, `r10-modem-ctl reconnect` / `modem-reset`
and the link watchdog bring the WAN up through `ubus`, and bearers and WAN
uptime come from the modem. `GET /api/v1/dataplane/status` shows
`supervisorState: "safe-mode"`. A data-plane configuration saved in safe mode
is stored and takes effect at the next normal start.

| Route | |
|---|---|
| `GET /api/v1/system/safe-mode` | `{ active, abnormalExits, threshold, windowSecs, heldForUpgrade }` (also `safeMode` in the bootstrap payload and `safeMode: true/false` in the authenticated `GET /api/v1/auth/status`) |
| `POST /api/v1/system/safe-mode/exit` | restart the daemon normally (409 when not in safe mode) |

`/etc/init.d/cellcored restart` and a reboot leave safe mode as well. If the
cause is still present, the loop is cut short again after the same number of
crashes. A `safe_mode` event (critical, notified by default) is recorded at
each safe-mode start.

While a self-upgrade is in its health gate the breaker does not engage
(`heldForUpgrade`): a new build that crash-loops has to keep failing the gate
so that the installer rolls it back.

## First-run marker

`GET /api/v1/auth/status` (authenticated) and `GET /api/v1/bootstrap` carry
`setupRequired`. It comes from `/etc/cellcore/setup.json`:

- At the first start of a fresh install the daemon writes `pending`.
- At the first start after an upgrade from a build without the marker, on a
  gateway that already has state of its own (settings, events, tokens, ACME
  configuration, data usage), it writes `complete`: an existing installation
  is never sent through the guide.
- `POST /api/v1/system/setup/complete` (body optional: `{ "skipped": true }`)
  writes `complete`. `DELETE` on the same route writes `pending` again.

The marker lives on flash, so `setupRequired` stays true across restarts and
reboots until the guide is finished or dismissed. Both routes need a
signed-in browser; API tokens cannot use them. `setupRequired` is not sent to
callers that are not signed in.

## Cellular WAN input guard (default deny)

The modem's cellular interfaces (`rmnet*`, `wwan*`) get an nftables chain,
`cellcore_ssh_wan_guard` in `table inet fw4`. It hooks `input` at priority -5, so it runs before
fw4's own input chain. Default deny is the default. The chain is installed by:

- cellcored at every start, in normal and in safe mode;
- `dropbear-lan-watchdog` at boot, which works without the daemon and keeps an identical copy of
  the rules (a unit test compares the two).

Both write `/etc/nftables.d/25-cellcore-ssh-lan.nft` so that a later `fw4 reload` restores the same
chain. Each include is run through `fw4 check` first, and an include fw4 refuses is removed again.

On `rmnet*`/`wwan*` the chain accepts only:

| Traffic | Why |
|---|---|
| `ct state established,related` | Replies to the modem's own traffic, and ICMP errors about it |
| ICMP `destination-unreachable` (includes fragmentation-needed), `time-exceeded`, `parameter-problem` | Path-MTU discovery and error reporting |
| ICMPv6 `destination-unreachable`, `packet-too-big`, `time-exceeded`, `parameter-problem` | The same for IPv6 |
| ICMPv6 router advertisement, neighbour solicitation and neighbour advertisement | The carrier's IPv6 addressing and address resolution |
| UDP from port 547 to port 546 over IPv6 | DHCPv6 replies to the client |

It drops TCP to the SSH port, 80 and 443 explicitly, and then drops everything else: echo
requests, MLD, DHCPv4, IPsec, and unsolicited TCP or UDP to any port.

An `accept` in this chain only ends this chain. The packet still has to pass fw4's input chain. On
a unit where fw4 already drops unsolicited WAN input (input policy drop, cellular interface in no
zone), the guard therefore changes nothing that works today. It only closes what fw4 would let in,
such as an enabled `Allow-*` rule or a WAN zone with input `ACCEPT`.

Traffic forwarded through the modem (LAN clients, IP Passthrough) does not pass this chain. The
security audit check `wan_fw4_policy` covers that side and fails on any of:

- an enabled rule with target `ACCEPT` from `wan`, `wan_all`, a zone that holds a cellular device
  or network, or `*`;
- such a zone with input or forward `ACCEPT`;
- an fw4 forward chain that does not drop by default.

The stock Quectel `Allow-*` rules ship disabled (`enabled '0'`) and do not count.

To keep only the SSH/80/443 drops, run the hardening action `wan_default_deny_off`. It creates
`/etc/cellcore/wan_default_deny.off`, which the daemon and the watchdog both honour.
`wan_default_deny` removes the file again.
