# CellCore HTTP API Reference & Stability Policy

## Stability Policy (`/api/v1/*`)

- **Additive compatibility within `v1`:** Existing JSON fields, Prometheus metric names, and HTTP status codes on `/api/v1/*` are kept backward-compatible across minor releases (`5.x`). New fields may be added to response objects; clients must ignore unknown keys.
- **Breaking changes** require a new path prefix (`/api/v2/*`) or a documented deprecation window of at least two minor releases.
- **Zero-AT read contract:** Telemetry scrapes (`/api/v1/metrics`, `/api/v1/dataplane/phy-capacity`, `/api/v1/dataplane/phy-capacity/stream`, `/api/v1/bootstrap`, `/api/v1/overview/pulse`) and cached read endpoints (`/api/v1/cellular/bands`, `/api/v1/cellular/mode`, `/api/v1/cellular/cell-lock`, `/api/v1/cellular/tuning`, `/api/v1/diagnostics/health`, `/api/v1/network/lan`) serve from daemon memory or write-through cache without issuing serial AT commands on repeat reads.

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
| `/api/v1/dataplane/phy-capacity/stream` | `GET` | `read` / `rw` | Server-Sent Events (SSE) push stream of PHY ceiling changes |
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

## Core Endpoint Groups

- **Bootstrap & Live Telemetry:** `/api/v1/bootstrap`, `/api/v1/overview/pulse`, `/api/v1/metrics`, `/api/v1/ws`, `/api/v1/events`
- **Cellular & Radio Control:** `/api/v1/cellular/{bands,mode,cell-lock,tuning,scan,align,mbn,profiles,tower-finder,gnss,ussd}`, `/api/v1/cellular/revert/{confirm,cancel}`, `/api/v1/modem/{refresh,at,secrets}`
- **Dataplane & Edge Networking:** `/api/v1/dataplane/{status,config,reconnect,phy-capacity,phy-capacity/stream,rrc-wake,firewall,lan,shaper,clat}`, `/api/v1/network/{lan,data-usage,data-usage/cycle,data-usage/alerts}`
- **Diagnostics & Performance:** `/api/v1/diagnostics/{health,snapshot,latency,linkwatch}`, `/api/v1/speedtest/{start,stop,history,servers}`
- **System, Security & Observability:** `/api/v1/system/{settings,logs,internals,maintenance,ota,reconcile,reboot,usb-gadget,acme,config-backup,firmware-ab/*}`, `/api/v1/security/{audit,harden,tokens}`, `/api/v1/notify`, `/api/v1/admin/{processes,netstat,access,system}`
