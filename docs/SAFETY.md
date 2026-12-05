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
               "applied":  { "lteBands": ["66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41","71"], "modePref": "AUTO", "nr5gDisableMode": 0 } },
    "cellLock": null, "attempts": 0 } }
```

### Keeping or cancelling

| Route | Effect |
|---|---|
| `GET /api/v1/cellular/revert` | `{ pendingRevert, lastRevert, defaultConfirmSecs }` |
| `POST /api/v1/cellular/revert/confirm` | keep the change; `confirmed` is `false` when nothing was pending |
| `POST /api/v1/cellular/revert/cancel` | put the previous setting back now; 502 with `pendingRevert` still set when the modem refused (the daemon keeps trying) |

`lastRevert` is `{ id, outcome, reason, at, detail }` with `outcome` one of
`confirmed`, `reverted`, `superseded`, `failed` and `reason` one of `confirm`,
`cancel`, `timeout`.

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
- A revert the modem refuses is tried 4 times, 20 s apart, then
  recorded as `failed` with a critical `radio_reverted` event.
- The trial is stored in `/etc/cellcore/pending-revert.json` before the
  response is sent. After a daemon restart or a reboot the countdown
  continues from the stored deadline, with at least 20 s left so the page can
  come back; with no usable wall clock the whole window runs again.
- Every revert emits a `radio_reverted` event (notified by default).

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
