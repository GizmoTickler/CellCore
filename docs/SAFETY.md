# Safety Nets: Keep-or-Revert Trials, Safe Mode, Setup Marker & WAN Guard

CellCore is designed for remote carrier-edge deployments where a bad RF lock, firewall edit, or crash loop could sever the only management link to the site.

## V7 shadow shaping policy

> **Implementation status (M4 verified):** `crates/cellcore-model/src/policy.rs` (`#![no_std]` `PolicyMode`, `PolicyProposal`, `PolicyDenial`, `PolicyDecision`, `ShadowTrialHarness`, `evaluate_shaping_policy()`, `evaluate_paired_window()`) is live and shadow policy status is exposed on `GET /api/v1/dataplane/shaper` (`runtime.shadowPolicy`) with zero silent or autonomous shaper writes (`allowedToWrite` stays `false`; `Autonomous` remains permanently disabled in 7.0).

The model reviews local uplink proposals without an executor or writer.
Observe is the default. Recommend can only describe a proposal; Assist
and Autonomous are disabled. A current policy revision, fresh scoped
queue evidence for the local uplink, consent, sole ownership, known
standby role and working baseline are required even for a recommendation.
Pending trials and emergency work take precedence. Never interpret an
incident diagnosis or a favorable paired comparison as write authority.

The test-only in-memory trial harness simulates a 10% maximum reduction,
30-minute cooldown, three trials per accounting day, and recovery before
new work. Its clock is synthetic. It is not a persistent restoration
backend, router ownership proof, or evidence of an applied improvement.
There is no new runtime control path to the existing shaper.

## V7 coordinator migration inventory (live coordinator + stop-condition fallbacks)

> **Implementation status (M2):** Pure `Gate` coordinator extracted into `#![no_std]` `crates/cellcore-model/src/coordinator.rs` (bridged via `safety/mod.rs` pending `cellcore-model/src/lib.rs` export at M2+M3 merge) and live `RecoveryCoordinator` wired on `AppState` across `Stage 2`, `PreferredSim` failback, `Route10` `ActionGate` (`5s`/`15s`/`20s` bounds), `CellLockScheduler`, and `Restore`. Per `plans/002-coordinator.md`, existing emergency bounded `radio_lock` fallbacks remain in place until cooperative cancellation/quiescence is proven across all remaining writers (`band_escape.rs`, `handlers/*`, `radio_tuning.rs`, `profiles.rs`, `revert.rs`, `mbn_trial.rs`, `qmi_loop.rs`). LinkWatch single nonblocking writer slot, detached Stage 2/4 workers, policy/IP-scope probe isolation, Stage 4 accepted/rejected/unconfirmed distinction, `AppState`-scoped scheduler bypass lists, strict `QUIMSLOT`/`CFUN`/QRTR online checks, strict MBN PDC/AutoSel evidence & partial repair, trial storage `507` + `dir.sync_all()`, `reviewToken` (`409 trial_changed`), strict object JSON (`400`), `cleanupOnly`, `recoveryBlocked`, `qmi_loop` coalescing/11-field `A-B-A` retirement/`StopUnconfirmed`, QRTR service identity/send-queue deadline, `multipdn` object-only slices/`slices-firewall.pending`, and `secroutes` scanner fixes are implemented in M2. (`scripts/tests/test_route10_reply.py` explicit refusal path requires M3's `cli.rs` update at M2+M3 merge.)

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

The shadow lease includes the requested SIM slot. Lease IDs are unique
across gate recreation within a process, not durable reboot identifiers.
Only a query issued after the write or worker loss can advance readback.
A retry supersedes its predecessor; the current response consumes its
query even on failure. Require a successful, unambiguous QUIMSLOT matching
the target or a successful CFUN read of 1, as appropriate. A stale callback
cannot consume another owner's query. These tests model request correlation,
not trusted transport provenance: a live adapter must own dispatch and
response pairing and must not substitute cached values.

The test-only SMD adapter owns a client clone, the command chosen from the
lease, and a single-use response. Its query budget (at most four seconds)
includes queue wait and time before consuming the reply. A late callback,
bare OK, command mismatch, failed transport or negative response is not
evidence. Reissue a read, never the mutation, to resolve uncertainty.
Production dispatch is not yet routed through this coordinator.

Radio or slot readback does not authorize a WDS reconnect. The test
coordinator rechecks role, generation, pending restoration, cancellation
and deadline before dispatch. If refused, the owner must confirm that
no reconnect is pending before yielding. If already started, it must
instead wait for the actual worker to finish, even after timeout or
emergency preemption. Neither case grants another writer on a timer.
The native reconnect helper queues both families and wakes the supervisor.
The HTTP and internal producers coalesce pending family requests by union
within one supervisor/SIM/mode epoch. Taking a batch separates the running
pass from later requests. Each batch has its own progress channel. The
worker reports pass completion only after publishing its snapshot. Changes
to mode, interface, mux, endpoint, profile, IP family, route table or active
passthrough destination and NAT settings retire queued work on publication.
DNS management alone does not retire a bearer request. A stale pass cannot
take a newer request even if the binding changes back before the next tick.
The worker also compares the SIM and supervisor identity from the start of
the pass under the queue lock before removing any pending batch. A
superseded epoch, shutdown or worker loss cannot signal successful completion.
Individual WDS bearer generations can change during the requested operation.

Neither admission nor pass completion proves healthy service. The shadow
worker checks the lease, the queued batch's channel identity, the current
epoch and admission context immediately before starting a pass. A stale
callback cannot take another request. A denied start drops the matching
queued batch and requires explicit drain confirmation. An epoch mismatch
requires fresh readback first. Once started, a worker retains ownership
through completion and quiescence even when an emergency is waiting.

Each shadow handoff ticket is tied to its outgoing lease, reservation
serial and original deadline. Withdrawal and requeue invalidate old
callbacks, even if the action and deadline are identical. A stalled
owner is reported, not replaced by a timer. These checks do not yet
serialize live writers.

LinkWatch now has a narrower live guard, separate from the maintenance
counter. Native stage-one admission, CFUN recovery, dual-SIM failover and
preferred-SIM return share one nonblocking writer slot per daemon. Claim
it before waiting for the radio or native configuration. Contention defers
the operation rather than joining another timeout path. Preferred-SIM
return keeps its due time. After dispatch the CFUN worker retains the slot
through restoration, readback and reconnect dispatch if its caller leaves.
Native stage one rechecks role, SIM and policy after the configuration wait;
rejected admission does not consume a retry or report recovery completion.

This slot does not serialize other writers, the vendor reconnect path or
cell-lock bypass. It does not drain WDS or change the emergency fallback
for unrelated radio lock holders.

The shadow coordinator enqueues into an isolated queue using the native batch code.
It stores the receipt on the owner and observes only that channel, not a
caller-supplied completion flag. A finished pass still requires independent
quiescence. An abandoned or invalidated batch requires fresh radio-online
or SIM-slot readback followed by confirmation that no reconnect is pending.
That path can report restoration only. Channel closure alone and elapsed
time are never success. Live callers still use admission only; this model
does not yet serialize physical writers or provide device readback.

SIM observations must distinguish a cached identity from a fresh reply.
The poller accepts a slot only from a successful QUIMSLOT command with one
unambiguous slot value. A failed or contradictory response preserves the
previous identity; that fallback is not evidence that a switch succeeded.
Presence detection and selection of the opposite slot use the same parser.
The radio-tuning snapshot also rejects contradictory or malformed slots.
The switch command's OK alone does not establish the active slot.

For an accepted LinkWatch SIM write, post_sim_slot owns cache retirement
and the one native reconnect request. Do not enqueue again after releasing
the radio guard. Same-epoch requests can coalesce only while pending: if
the worker already took the batch, the later request starts a second pass.
LinkWatch submits the slot write synchronously after the final authority
check. A worker owns the reply receiver, writer slot and any acquired radio
guard through cache retirement and reconnect admission. Cancelling the
caller after submission does not cancel that worker or resubmit the write.
Stage 4 distinguishes acceptance, rejection and an unconfirmed outcome.
After a negative slot-write response, one bounded slot query must confirm
the original slot before immediate CFUN fallback. An error can follow an
applied write. A lost write reply, missing or malformed readback, or a
readback showing the target slot counts as an attempt and retires stale
identity without a reconnect request or immediate CFUN. Acceptance is not
proof of an active slot or bearer. No automatic write retry or ownership
across a daemon restart is implied.

Polls capture the SIM switch marker before consulting cached identity or
dispatching commands. Explicit changes and detected slot transitions retire
subscriber identifiers, the number, masked fields, operator cache and old
slot/number replies together. Lock order for this transition is modem,
secrets, then SPN cache; never perform modem I/O under these guards. A
switch advances the marker even within a single clock tick. A poll with an
older marker must not publish its response or request profile alignment.
The first slot observation after an explicit invalidation is not itself a
second switch. The profile worker rechecks its card and marker after radio
lock acquisition and discovery. Command acceptance is not readback. If MBN
selection stops after requesting AutoSel off, its state remains unverified;
there is no new automatic restoration or claim of atomicity here.

The separate test-only profile journal records intent before each operation.
Reopening it never grants permission to select a profile. Recovery requires
independent evidence of subscriber continuity, exclusive control, a quiet
transport and an eligible role. A single AutoSel repair is recorded before
dispatch. If interrupted there, hold rather than reissue it. A completed
record permits cleanup only. The production worker does not yet use this
journal; it is not a substitute for the pending trial record.

An absent or unknown QRTR mode and a failed, ambiguous or missing CFUN
reply do not set the radio online. The last cached value can remain visible,
including an old online state. Never use it alone as fresh evidence of
restoration or WAN service.

| Existing entry point | Resource / current wait | Required boundary |
| --- | --- | --- |
| telemetry/linkwatch.rs: preferred SIM failback | SIM + WDS; defer if the 8 s radio lock wait expires | Recheck policy, SIM, generation, pending trials and serving role after locking and after presence discovery. Exclusive coordinator lease, independent slot readback and worker acknowledgement still pending. |
| telemetry/linkwatch.rs: stage 2 | CFUN + both WDS families; continues after 8 s unless deferred | Reject a changed SIM marker after waiting. After CFUN=0, restore and verify CFUN=1 before transfer. |
| telemetry/linkwatch.rs: stage 4 | SIM + both families; continues after 8 s unless deferred | Reject a changed SIM marker after waiting or during discovery, without CFUN fallback. Confirm actual slot and reconnect before transfer. |
| ipc.rs: WAN restart / modem reset | CFUN, then native WDS or WAN; continues after 5 s | Preserve Route10 priority across the reconnect phase even after the legacy radio guard drops. |
| telemetry/cell_lock.rs and band_escape.rs | Lock / band writes with bounded waits | Require recorded prior settings and a safe restoration boundary. |
| handlers/radio.rs, handlers/cellular.rs, radio_tuning.rs, profiles.rs | Operator and profile changes, mixed lock paths | Align with revert.rs and mbn_trial.rs; do not nest admission waits inside radio or config locks. |
| dataplane/qmi_loop.rs | Native WDS session lifecycle | Observe replacement and SSR generations. A standalone WDS retry cannot overlap a SIM or CFUN mutation. |
| profiles.rs: tick_cell_lock_schedule | Scheduled LTE/NR writes; optional, deferred on contention for settings or channel cache | After the radio lock, recheck serving role, SIM marker, pending trial, bypass, schedule window, lock settings, channel cache and engaged marker. This is a pre-dispatch check only. An engaged marker alone does not prove restoration after a partial batch. |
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
The IPC maintenance indication counts LinkWatch and cell-lock recovery
scopes. A nested bypass or cancelled task releases only its own scope.
IPC checks the count before awaiting other status sources and again before
returning a negative result. This reports activity, not a writer lease:
dropping a task does not prove its commands stopped. The SIM marker checks
cover a queued request, not a hardware change that has not yet been observed.
They do not authorize cancellation of an already dispatched restoration.

LinkWatch checks the SIM, target, enablement, interval, latency settings
and recovery policy before accepting a probe result, including a success.
If the settings cannot be read immediately at publication, the result is
discarded rather than resetting the retry budget. A different SIM, target,
policy or gateway IP family scope starts fresh failure and latency streaks,
not a fresh recovery budget. These are snapshot comparisons, not a history
of settings changes between reads. Before recovery the daemon rechecks
the same measurement context. A queued
radio action must also match the recovery options and thresholds it saw
at admission. Deferral alone does not identify who is carrying traffic.
These checks do not stop an in-flight command or prove modem quiescence.

Stage two transfers its existing guard, if acquired, to a worker. Dropping
the caller after dispatch does not cancel the worker's CFUN=1 retries,
bounded CFUN readback or reconnect request. The worker reports an attempt,
not recovery. An absent, ambiguous or non-online readback is logged as
unverified even after an OK. The maintenance scope covers the reconnect
request, not the lifetime of an asynchronously admitted WDS operation.
The legacy guard still drops before reconnect and the eight-second emergency
fallback can still run without it. Neither proves exclusive ownership.
Runtime migration still needs a safe timeout handoff, restart repair,
physical drain confirmation, and indirect writer coverage.

Route10 action tokens identify an individual run. A late completion after
the emergency retry window cannot release a successor's gate. A worker
join failure received within the reply budget returns an IPC error, not a
success reply. A reply timeout still reports work in progress. The gate
does not prove that a replaced worker or the underlying modem is idle.

WAN restart and modem reset queue for the same per-daemon recovery writer
that LinkWatch takes without waiting. A warning at five seconds preserves
queue position. At 15 seconds the queued request fails, leaving the holder
alone and allowing time for an explicit refusal inside the 20-second IPC
budget. A ready slot at the deadline is too late. After waiting, the worker
checks token identity and age before recording a start or executing. Only
admission is bounded this way; the worker retains the slot through reconnect
dispatch even if the client disconnects. The separate five-second emergency
radio-lock fallback remains. Neither guard certifies WDS completion.

The forced-command CLI reports an explicit daemon rejection on stderr and
exits nonzero. Only a failed IPC exchange enters the existing lock-checked
fallback. Normal completion and duplicate in-progress lines are unchanged.
Run `CELLCORE_BIN=$PWD/target/debug/cellcored python3 scripts/tests/test_route10_reply.py`
after a locked debug build to check these replies with a private socket
and a held device lock. This does not exercise an actual router.

For a queued native reconnect, the supervisor checks the original boot,
SIM and bearer configuration generations, shutdown state and QRTR restart
counter before stopping a family, between family stops and before resuming
after cleanup. If the binding changed, it invalidates that batch and starts
a fresh supervisor pass. A stop already submitted is not undone. Stop RPC
errors are not proof of disconnection, nor does the end-of-pass receipt
verify physical drain. The queued receipt covers only that reconnect.

Each queued family gets at most one stop attempt per batch. A successful
stop reply must be followed by an explicit disconnected status for that
family, without a reconfiguration request. Missing, duplicate, malformed
or late evidence does not count. Incomplete coverage yields
`StopUnconfirmed` on normal pass completion; a stale binding invalidates
the batch. Neither outcome grants another writer permission to proceed.
Even complete observations do not certify that every modem worker stopped.

The QRTR deadline includes waiting to send. Cancellation retires only
the matching local registration, and reader shutdown closes admission
and drops pending replies. This bounds local waiting, not modem execution:
an already submitted request may still take effect. While a send is
blocked, reader shutdown wakes the caller. A successful reply observed
before dispatch is rejected rather than treated as an acknowledgement.

On bearer replacement the supervisor discards the old family's usability,
failure streak and pending repair before advertising the new client. The
other family's state is independent. A changed supervisor, SIM or bearer
configuration retires both local probe sessions, even with unchanged WDS
clients. A queued probe cannot complete the previous session's streak.
Automatic repair rechecks the binding between family stops. These checks
do not add traffic, confirm physical teardown or authorize another writer.

Native configuration teardown, family removal and automatic bearer repair
check the supervisor, SIM, configuration and QRTR restart generation before
each WDS stop. A successful stop adds at most one status read for that
family (three-second deadline). Missing or ambiguous evidence is logged
as unconfirmed. A stale pass discards the old local handle rather than
sending it again. Local cleanup may already have begun; this is not an
atomic rollback of kernel state or cancellation of a submitted modem RPC.
Normal native restart keeps the hitless path. Explicit exit teardown uses
the existing single stop attempt without a new read or a drain claim.

Multi-PDN reconciliation reloads the persisted slice list after taking
the reconciliation lock. The background health scan cannot reapply its
earlier list. Administrative save, firewall application and reconciliation
share this lock in that order. Missing configuration still means no
configured slices; unreadable records or records without an explicit
slice list are not removal instructions. Stored configurations and slices
must be JSON objects, not positional arrays. This lock is process-local and
does not prove secondary modem calls have stopped or that firewall and
storage updates are atomic.

Before saving a changed set of slice links, the daemon writes
`/etc/cellcore/slices-firewall.pending`. While this marker exists,
startup, periodic and CLI reconciliation refuse to apply disk state.
Review the saved slices and save the desired set again, even if unchanged.
The save retries the firewall and clears the marker only on success.
Do not delete the marker manually. This prevents replay after a failed
or interrupted save; it does not undo already active routes, attest the
live ruleset or coordinate unrelated firewall writers.

After admission a worker owns the slice lock through route programming
and runtime publication, even when the requesting connection goes away.
An interrupted health check retains unconsumed sessions. A stop consumes
its handle before waiting. Timeout, uncertain status and a failed settings
read are not proof of disconnection: keep the previous routes and retry
without reporting fresh health. A live client needs a matching family
disconnect to authorize replacement. Explicit configuration removal and
profile changes still retire their own calls.

QRTR sockets share a service identity invalidated by endpoint replacement,
withdrawal or modem restart. Re-announcing an identical endpoint without
withdrawal preserves it. Readers that fall behind check identity instead
of equating every backlog with a restart. This guards local dispatch and
reply acceptance, not modem-side completion or cross-writer SIM ownership.

The scheduler keeps observed and temporarily bypassed channel lists on
the daemon instance. A restart loads bypass channels from the existing
tmpfs record. A boot probe checks the SIM marker, read cache epoch, settings,
pending trial and ownership marker before publishing its result. If it
cannot immediately take the radio lock it leaves discovery for a later tick.

---

## 1. Keep-or-Revert Trials (Radio & Firewall)

### Radio Trials (`crates/cellcored/src/revert.rs`, `mbn_trial.rs`)

> **Implementation status (M0 baseline):** Pre-write `/etc/cellcore/pending-revert.json` (`partial: true`) persistence is live; the 7.x `HTTP 507` refusal, `dir.sync_all()` check, `reviewToken` (`409 trial_changed`), `cleanupOnly`, `recoveryBlocked`, strict MBN PDC+AutoSel evidence, and partial MBN repair extensions described below are planned for V7-02 reconstruction (M2).

Band locks, RAT mode changes, PCI/ARFCN cell locks, MBN profile switches, and PHY tuning edits can be applied **on trial**. `cellcored` persists the pre-change baseline to `/etc/cellcore/pending-revert.json` (`0600`, `partial: true`) **before** issuing the first modem write, runs the countdown inside the daemon (independent of browser connectivity), and restores the baseline automatically unless confirmed in time.

If preparation reports a storage failure, the handler returns HTTP 507 before issuing the write, including on unlock. A countdown in RAM cannot protect a change across a restart. This refusal does not apply to failures replacing the partial record after dispatch. The host rename-failure fixture does not establish power-loss durability or device behavior.

The trial writer checks directory sync after rename. Keep acquires the radio lock, rejects a changed trial, and transfers ownership to the worker performing unlink and directory sync. Failure does not publish a confirmed outcome. A countdown pass reads the deadline only after acquiring the same lock: adding a change can preserve the ID while renewing the deadline.

The browser echoes the daemon's opaque `reviewToken` on Keep, forced Keep and Revert. The daemon checks the reviewed snapshot under the radio lock before acting. The persisted revision changes even when a merged trial keeps the same ID, settings and wall-clock deadline. Countdown ticks alone do not change it. A 409 `trial_changed` requires a fresh review, not an automatic retry. A legacy client omitting the token cannot detect a replacement in transit. This check does not replace authentication, link checks or rollback storage.

When rollback has finished but journal deletion fails, the running daemon blocks new trials and Keep, reports `cleanupOnly`, and retries deletion without replaying the modem operation. This marker is in memory, not a guarantee across power loss. Check the current state after a daemon restart. An MBN record update failure stops the requested restart and initiates repair under the same lock.

At startup the daemon awaits journal discovery before launching the background and IPC writers. A missing file is normal. Read or parse failures, missing trial identity or settings, and out-of-range windows inhibit new trials and automatic MBN selection. Preserve the record; do not use deletion as a diagnostic step. Check storage and compare the saved baseline with independently verified modem state before operator-directed recovery. This guard does not serialize all other modem writers.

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
- **MBN trial evidence:** A PDC selection is not evidence for the AT-only AutoSel flag. Both transports require a successful unambiguous AutoSel response. Reject conflicting AT selections and activations, damaged flags and duplicate IDs or names. A failure after PDC dispatch is uncertain, not permission to replay the mutation over AT.
- **Partial MBN repair:** Reread the state before each retry, skip settings already restored, and confirm AutoSel and the selected profile before reporting completion or requesting a restart. An unreadable or mismatched result keeps the repair pending. The separate automatic profile worker is not yet covered by this trial protocol.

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
