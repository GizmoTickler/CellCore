# CellCore HTTP API Reference & Stability Policy

## Stability Policy (`/api/v1/*`)

- **Additive compatibility within `v1`:** Existing JSON fields, Prometheus metric names, and HTTP status codes on `/api/v1/*` are kept backward-compatible across minor releases (`5.x`). New fields may be added to response objects; clients must ignore unknown keys.
- **Breaking changes** require a new path prefix (`/api/v2/*`) or a documented deprecation window of at least two minor releases.
- **Zero-AT read contract:** Telemetry scrapes (`/api/v1/metrics`, `/api/v1/dataplane/phy-capacity`, `/api/v1/dataplane/phy-capacity/stream`, `/api/v1/bootstrap`, `/api/v1/overview/pulse`) and cached read endpoints (`/api/v1/cellular/bands`, `/api/v1/cellular/mode`, `/api/v1/cellular/cell-lock`, `/api/v1/cellular/tuning`, `/api/v1/diagnostics/health`, `/api/v1/network/lan`) serve from daemon memory or write-through cache without issuing serial AT commands on repeat reads.
  - The `/cellular/{bands,mode,cell-lock,tuning}` caches are dropped after every radio write the daemon makes, including automatic ones (keep-or-revert rollback, cell-lock dead-man bypass/restore, schedules, SIM switch, profile APN/MBN sync), and expire after 5 minutes as a backstop for changes made outside the daemon. Only a request re-reads the modem; nothing is refreshed in the background.
  - `GET /cellular/tuning` caches the `tuning` settings only. `phy` always comes from the telemetry poller's latest readings; if nothing has polled the PHY for 60 s (no viewer connected), the request reads the modem. `?refresh=1` always does.

## Radio trial storage errors (7.x)

> **Implementation status (7.0.0):** Live in `cellcored` (`revert.rs`, `mbn_trial.rs`, `handlers/`). `HTTP 507` pre-write refusals, `dir.sync_all()`, `reviewToken` (`409 trial_changed`), strict object-only trial JSON validation (`HTTP 400`), `cleanupOnly`, and `recoveryBlocked` are enforced on the radio trial API.

For a keep-or-revert request on `/api/v1/cellular/{bands,mode,cell-lock,mbn,tuning}`, including DELETE to unlock a cell, HTTP `507 Insufficient Storage` means the daemon failed to prepare the rollback record **before dispatching any change**. The JSON response is `{"status":"error","error":"The rollback record could not be stored. Nothing was changed."}`. Read-only baseline queries may already have run. A previous trial, if present, is not confirmed by this failure.

Keep the requested confirmation window. Check persistent storage and the existing pending trial before resubmitting; never retry automatically without protection. A failure after dispatch is different: inspect the pending state and actual modem configuration rather than assuming no change.

The operation and response body distinguish two other storage failures from a pre-write refusal:

- `POST /api/v1/cellular/revert/confirm` and `/cancel`: echo the opaque `pendingRevert.reviewToken` in the JSON body as `reviewToken`, including on forced Keep. It covers the trial revision, not the ticking countdown. HTTP 409 `trial_changed` means the reviewed revision is no longer pending. Refresh and review again; do not automatically replay the action or transfer force approval. The token is a concurrency precondition, not authorization.
- **Trial request format:** A nonempty body must be a JSON object. The only permitted fields are `reviewToken` (nonblank string) and `force` (boolean, meaningful only for Keep). For example, send `{"reviewToken":"<reviewed revision>","force":true}` only after explicit approval to keep a disconnected link. Arrays, null, duplicate or unknown fields, invalid types and malformed JSON return HTTP 400 without consuming the trial. A zero-byte body or `{}` remains valid for legacy clients, but omitting the token cannot detect replacement before the request reached the daemon.
- `POST /api/v1/cellular/revert/confirm`: HTTP 507, `code: "rollback_storage"`, `confirmed: false` means the daemon could not durably clear the trial. The countdown continues. Read the current status before retrying. A Keep that waited behind a change to the trial returns 409 rather than accepting a different configuration.
- `POST /api/v1/cellular/mbn`: HTTP 507 with `code: "rollback_storage"` after selection means the write occurred but the updated trial could not be recorded. The daemon stops the requested restart and attempts restoration. Inspect `pendingRevert` and `lastRevert`, not the status number alone.

Optional `pendingRevert.cleanupOnly: true` means modem work has ended but removal of the rollback record is still pending. The daemon retries storage, not the modem commands. Do not offer Keep or a force override. The field is absent outside cleanup. On a lost response, reread `GET /api/v1/cellular/revert`; disconnecting does not cancel a dispatched confirmation.

If `GET /api/v1/cellular/revert` reports `recoveryBlocked: true`, the daemon could not load the saved rollback state at startup. A null `pendingRevert` in this case is not evidence that the previous change ended. Keep the record for recovery and check persistent storage before attempting another trial.

## Cached directional rates (7.x)

> **Implementation status (7.0.0):** Live in `dataplane/phy_capacity.rs` and `obs/metrics.rs`, emitting nullable `downlinkRate`/`uplinkRate` on `/api/v1/dataplane/phy-capacity` + SSE and `cellcore_wan_observed_counter_bps` on `/api/v1/metrics`.

The PHY snapshot and its SSE stream add `downlinkRate` and `uplinkRate`.
When `basis` is `primaryInterfaceCounter`, `deliveredBps` is a positive
primary cellular interface counter rate, not application goodput or a
measurement of available capacity. `ageMs` uses the traffic sampler's
whole-second wall timestamp, not the PHY monotonic update clock.
Samples older than 2,000 ms, future timestamps, interface mismatches,
down interfaces and ambiguous zero/reset readings do not yield a rate.
Unavailable directions have null rates and age. Offloaded transit can
indicate activity but cannot be split into upload and download rates.
The corresponding `cellcore_wan_observed_counter_bps` metric omits missing
directions. Existing throughput metrics and router keys are unchanged.

The sampler cannot prove scheduling grants or independent sustained
demand. `scheduledBps`, `sustainableBps` and `sustainableRangeBps` stay
null and `qualifiedSamples` stays zero. The PHY ceiling is not substituted.

## Assurance snapshots (7.x)

> **Implementation status (M4 verified):** `GET /api/v1/assurance` (including `expiresInMs` and downstream router verdicts), `GET /api/v1/assurance/incidents` (including opening `diagnosis`), `GET /api/v1/assurance/router`, and `POST /api/v1/assurance/observations` (`TokenKind::Reporter` only) are live, and `cellcore-model::service_checks::Ledger` enforces prepaid checkpoint reread without extra writes. The filesystem budget adapter, schedule dispatch, and one-shot service runner remain `#[cfg(test)]`-only.

Both GETs require authentication and accept a read token. They return
`schemaVersion: 1` and a daemon-lifetime opaque `epoch`. Neither schedules
work, issues AT commands, nor counts a read as a probe result.

- `/api/v1/assurance`: `coverage` is `gateway_transport` or `none`.
  Each of the four IPv4/IPv6 × gateway/downstream paths includes a
  generation (boot, SIM, bearer, mode counters), verdict, reason codes and
  monotonic `ageMs` and `expiresInMs` (both null without an applicable
  sample). Remaining validity uses the original dispatch cadence and
  saturates at zero. Count elapsed time from local request start, not
  response arrival. Missing lifetime cannot sustain a verified verdict.
  A gateway pass
  cannot verify a downstream client, DNS, TLS or HTTP.
- `/api/v1/assurance/incidents`: returns up to 16 incident summaries and
  64 transitions. Start without parameters, then send
  `?after=<cursor>&epoch=<epoch>`. Only transitions are filtered. Replace
  local state on epoch change or `reset: true` (expired, mismatched or
  future cursor). Check `lostSummaries` and `lostTransitions` for overflow.
  IDs are scoped to the epoch. Ages are elapsed milliseconds, not timestamps.
  Each summary's `nearbyEventIds` lists up to four preceding radio, bearer,
  thermal or failover events, newest first, within 30 seconds of opening
  and in the same path generation. These are contextual references, not
  causes. They are frozen at open; events can subsequently leave the
  event ring. Restored event logs do not populate this context.
  The additive `diagnosis` object reports `ruleVersion`, `primaryAtOpen`,
  `rankedAtOpen` (up to three items) and `vetoCfunAtOpen`. These describe
  the opening snapshot, never a current authorization. Each candidate has
  a reason code, confidence band, two supporting IDs, optional contrary ID,
  a suggested check and remaining validity in milliseconds (zero at expiry).
  Unknown codes must not trigger an action. Untyped IDs alone yield
  `unknown` and an empty list. The current gateway transport producer
  supplies contextual IDs only; typed diagnoses are tested with synthetic
  events, not enabled for automatic remediation.

Three distinct failed results spanning at least 10 seconds open a gateway
transport incident. Two passes at least one normal interval apart recover
it. A timeout breaks the streak; it is not proof of failure. A generation
change retires the incident without asserting recovery. An empty incident
list does not prove that a connection works.

### Optional service checks: implementation boundary

The current endpoints report existing transport observations only. There
is no service-check configuration endpoint or active scheduler. The
following rules apply to the admission model, not to the existing gateway
liveness traffic:

- One shared allowance covers all approved targets and both address
  families. An unknown path, missing approval or unknown cost cannot
  dispatch a check. Only one check can hold a ticket at a time.
- Reserve bytes before issuing a ticket. Each durable reservation covers
  at least one sixteenth of the allowance, or the balance if smaller.
  This bounds successful checkpoint replacements to 16 per fixed 24-hour
  window. This is not a rolling 24-hour cap or a count of physical writes.
- A restart restores only bytes not yet reserved and starts a new 24-hour
  wait before replenishment. Unused reserved credit is lost. A missing
  checkpoint or changed limit grants zero credit until that wait expires.
  An unreadable or invalid checkpoint prevents startup of the check
  ledger. Before spending prepaid credit or saving a new reservation, the
  ledger rereads the checkpoint and compares it with its last known state.
  A mismatch, read error or failed save blocks admissions until storage is
  reopened. This adds no writes on the prepaid path.
- Never interpret an admission denial as service failure or trigger a
  bearer reset. Recheck the deadline and current approval and path after
  blocking storage work and before sending any traffic.

The filesystem adapter, schedule dispatch and one-shot runner are exercised
in tests only. No public API starts a check. The model selects at most one
of 16 profiles per interval, without catching up on missed intervals.
Selection is not permission to transmit. The isolated harness requires a
synthetic reservation for the exact profile, path generation and quoted
cost. The quote and issuer must remain current after durable admission
and when accepting the result. A changed or unknown cost, missing
reservation or revoked issuer yields
unverified, not failed. If cancellation interrupts a check after ledger
handoff, reopen the durable ledger rather than returning prepaid credit.
The Linux runner accepts a target from an immutable approved profile,
binds a socket to the corresponding interface and address family, and
checks the profile again after reservation and when recording the result.
It does not resolve arbitrary hostnames. DNS accepts direct A or AAAA
answers for the configured name; it does not follow aliases. Incomplete
answer sets, trailing bytes and unsupported authority or additional
sections yield unverified. TLS requires
trusted roots and hostname verification. HTTPS sends one unauthenticated
`HEAD /` and accepts only 2xx; redirects are not followed.

The runner caps bytes at the socket, not at the cellular network. TLS
records count against the socket budget, but IP headers, TCP retransmits
and excess inbound datagrams cannot be accounted for by this cap. Before
enabling the runner, provision one private state directory outside
configuration restores, verify actual write amplification on hardware and
enforce the approved wire-cost bound in the transport.
The checkpoint detects accidental damage. A new owner cannot distinguish
an older valid file from current state, so never restore this file from a
configuration backup.

To run the isolated Linux test, build the test executable outside the
namespace. The resulting namespace has no external network interface.

```bash
set -euo pipefail
exe=$(cargo test --locked -p cellcored --no-run --message-format=json |
  python3 -c 'import json, sys; print(next(x["executable"] for x in map(json.loads, sys.stdin) if x.get("executable") and x["target"]["name"] == "cellcored" and x["profile"]["test"]))')
timeout 40s unshare --user --map-root-user --net -- bash -ec '
  ip link set lo up
  ip addr add 192.0.2.15/32 dev lo
  ip -6 addr add 2001:db8::15/128 dev lo nodad
  exec "$1" assurance::runner::tests::v7_03_isolated_service_round_trip --exact --ignored
' _ "$exe"
```

## WAN transport evidence (7.x)

`GET /api/v1/metrics` reads cached evidence. Scraping does not dispatch a probe.
The following gauges describe separate IPv4 and IPv6 paths. They do not
establish DNS or application health.

- `cellcore_dataplane_wds_connected{family}`: native WDS bearer state.
- `cellcore_wan_family_evidence{family,vantage,verdict}`: native mode only, one active verdict
  (value 1) for each reported pair of family (`v4`, `v6`) and vantage
  (`gateway`, `downstream`). A missing series is not a successful check.
- `cellcore_wan_family_evidence_age_seconds{family,vantage}`: monotonic age
  of the observation, including stale observations. Omitted when no sample
  applies. An omitted age must not be interpreted as zero.
- `cellcore_wan_family_usable{family}`: deprecated, retained through 7.x.
  When the legacy probe result is absent this returns the WDS connected
  flag. Do not use it as proof of service or as an input to new automation.

| Verdict | Meaning |
| --- | --- |
| `disconnected` | No connected bearer for this family. |
| `unverified` | Connected, but no applicable observation. |
| `verified` | A current transport check succeeded from this vantage. |
| `failed` | A current check reported failure. This alone does not authorize recovery. |
| `stale` | The prior observation has expired. |
| `unsupported` | This vantage cannot perform the check in this mode. |

For example, in IPv4 passthrough the gateway does not own the client
address. Its IPv4 check is unsupported, not failed. Neither a connected
bearer nor a successful gateway IPv6 probe verifies downstream IPv4.
Until a downstream observer supplies evidence, that connected path remains
unverified. Do not substitute gateway evidence for a missing router report.

## Authentication & Token Scopes

| Auth method | Header / Cookie | Permitted surface |
| --- | --- | --- |
| Browser session | `Cookie: qm_session=...` + `X-CSRF-Token` on mutations | Full API + WebSocket (`/api/v1/ws`, exact `Origin` match) |
| Read-only API token (`read`) | `Authorization: Bearer qmt_...` | Read-only GET endpoints & `/api/v1/metrics` |
| Read-write API token (`rw`) | `Authorization: Bearer qmt_...` | `read` + `RW_MUTATE` operational endpoints (excluding root-password, OTA, firmware A/B, and VPN enrollment) |

## Router Integration (HTTPS, Replaces SSH Forced Command)

Backup routers (such as Alta Route10) should use token-authenticated HTTPS over verified TLS instead of SSH `known_hosts` pinning:

| Endpoint | Method | Token scope | Purpose |
| --- | --- | --- | --- |
| `/api/v1/metrics` | `GET` | `read` / `rw` | Prometheus telemetry scrape (0 AT commands, cached daemon state) |
| `/api/v1/dataplane/phy-capacity` | `GET` | `read` / `rw` | Real-time PHY ceiling & pre-congestion JSON snapshot |
| `/api/v1/dataplane/phy-capacity/stream` | `GET` | `read` / `rw` | Server-Sent Events (SSE) push stream of PHY ceiling changes; ends when its session or token is revoked or expires |
| `/api/v1/failover` | `GET` | `read` / `rw` | Current failover state, source (`hint` / `throughput`), and episode counters |
| `/api/v1/failover/role` | `POST` | `rw` | Deliver router role hint (`{"role":"active"\|"standby"\|"clear"}`); activating triggers an immediate bearer liveness probe |
| `/api/v1/failover/recovery` | `POST` | `rw` | Trigger single-flight staged recovery (`{"action":"wan-restart"\|"modem-reset"\|"reboot"}`); never blocked by failover-active guard |

### Example (Route10 watchdog)

```sh
# Deliver failover role hint
curl -fsS -H "Authorization: Bearer $RW_TOKEN" -H "Content-Type: application/json" \
  -d '{"role":"standby"}' https://mgateway1.achva.casa/api/v1/failover/role

# Stage-1 WAN recovery
curl -fsS -H "Authorization: Bearer $RW_TOKEN" -H "Content-Type: application/json" \
  -d '{"action":"wan-restart"}' https://mgateway1.achva.casa/api/v1/failover/recovery
```

## Stored Secrets & Changed Destinations

Write-only secrets are kept when a request omits them, but only for the server they were entered for. A request that changes the destination without sending the secret again is refused as a whole with HTTP `400` and `{"status":"error","error":"..."}`:

| Endpoint | Destination | Secret to send again |
| --- | --- | --- |
| `POST /api/v1/notify` | `email.smtpHost`, `email.smtpPort` | `email.smtpPassword` |
| `POST /api/v1/notify` | scheme, host, or port of `webhook.url` | `value` of every entry in `webhook.headers` (or `headers: []`) |
| `POST /api/v1/notify` | scheme, host, or port of `ntfy.url` | `ntfy.token` (or `""` for none) |
| `PUT /api/v1/system/acme` | ZoneCore `apiUrl` origin, `tlsSni`, `caPem`, `caPemPath`; webhook `url` origin; RFC 2136 `server` | the provider's `apiToken` / `bearerToken` / `tsigSecret` |

Setting `webhook.url` or `ntfy.url` to `""` also deletes the stored header values or token.

## Core Endpoint Groups

- **Bootstrap & Live Telemetry:** `/api/v1/bootstrap`, `/api/v1/overview/pulse`, `/api/v1/metrics`, `/api/v1/ws`, `/api/v1/events`
- **Cellular & Radio Control:** `/api/v1/cellular/{bands,mode,cell-lock,tuning,scan,align,mbn,profiles,tower-finder,gnss,ussd}`, `/api/v1/cellular/revert/{confirm,cancel}`, `/api/v1/modem/{refresh,at,secrets}`
- **Dataplane & Edge Networking:** `/api/v1/dataplane/{status,config,reconnect,phy-capacity,phy-capacity/stream,rrc-wake,firewall,lan,shaper,clat}`, `/api/v1/network/{lan,data-usage,data-usage/cycle,data-usage/alerts}`
- **Diagnostics & Performance:** `/api/v1/diagnostics/{health,snapshot,latency,linkwatch}`, `/api/v1/speedtest/{start,stop,history,servers}`
- **System, Security & Observability:** `/api/v1/system/{settings,logs,internals,maintenance,ota,ota/bundle,reconcile,reboot,usb-gadget,acme,config-backup,firmware-ab/*}`, `/api/v1/security/{audit,harden,tokens}`, `/api/v1/notify`, `/api/v1/admin/{processes,netstat,access,system}`

## Response & Delivery Notes

- **`GET /api/v1/system/logs`** returns `logs`, `source` and `hiddenVendorLines`. For the system log, high-frequency Qualcomm `qms`/`LOWI` netlink lines are left out and counted in `hiddenVendorLines`. With `search` set nothing is left out (the count is `0`). The search matches the redacted text.
- **`GET /api/v1/admin/processes`** computes `cpu` over a window of at least 500 ms. The first call (or the first after 30 s) takes that long; later calls answer at once.
- **`POST /api/v1/dataplane/config`**: `ipptMac` takes a MAC address or `"auto"` (learn the first downstream client, returned as `null`). Turning on `ippt` in native mode without either is refused with `400`; a gateway already set to `"auto"` in the LAN panel accepts any other change.
- **Notifications** are retried once after 2 s. Both attempts carry the same ID: `Idempotency-Key` on webhook and ntfy requests (a configured header of that name wins) and `Message-ID` on email. The ID differs per event and gateway. Receivers that ignore it can still see a duplicate if the first attempt was accepted but its reply was lost.
- **Registration loss** is recorded as a `registration_lost` warning on the first modem indication, and as a critical event once it has lasted at least 3 s.
