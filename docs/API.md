# CellCore HTTP API Reference & Stability Policy

## Stability Policy (`/api/v1/*`)

- **Additive compatibility within `v1`:** Existing JSON fields, Prometheus metric names, and HTTP status codes on `/api/v1/*` are kept backward-compatible across minor releases (`5.x`). New fields may be added to response objects; clients must ignore unknown keys.
- **Breaking changes** require a new path prefix (`/api/v2/*`) or a documented deprecation window of at least two minor releases.
- **Zero-AT read contract:** Telemetry scrapes (`/api/v1/metrics`, `/api/v1/dataplane/phy-capacity`, `/api/v1/dataplane/phy-capacity/stream`, `/api/v1/bootstrap`, `/api/v1/overview/pulse`) and cached read endpoints (`/api/v1/cellular/bands`, `/api/v1/cellular/mode`, `/api/v1/cellular/cell-lock`, `/api/v1/cellular/tuning`, `/api/v1/diagnostics/health`, `/api/v1/network/lan`) serve from daemon memory or write-through cache without issuing serial AT commands on repeat reads.
  - The `/cellular/{bands,mode,cell-lock,tuning}` caches are dropped after every radio write the daemon makes, including automatic ones (keep-or-revert rollback, cell-lock dead-man bypass/restore, schedules, SIM switch, profile APN/MBN sync), and expire after 5 minutes as a backstop for changes made outside the daemon. Only a request re-reads the modem; nothing is refreshed in the background.
  - `GET /cellular/tuning` caches the `tuning` settings only. `phy` always comes from the telemetry poller's latest readings; if nothing has polled the PHY for 60 s (no viewer connected), the request reads the modem. `?refresh=1` always does.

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
