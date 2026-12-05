# API tokens

Long-lived bearer tokens for scripts and monitoring. Create, list and revoke them in
System › Security & Units › API tokens. Doing that needs a signed-in browser; a token can never manage tokens.

```
Authorization: Bearer qmt_<16 hex id>_<64 hex secret>
```

The daemon stores only `sha256(token)` in `/etc/cellcore/api_tokens.json` (mode 0600), and the
plaintext is shown once at creation. A token can have an expiry of 1–3650 days. A `rw` token created
without one expires after 90 days; a `read` token created without one does not expire. At most 16
tokens exist at a time (revoke one to create another), and names are unique. The daemon tracks when
each token was last used and from which IP, and a revoke takes effect immediately. After 10 failed
token attempts from one IP within a minute, that IP gets HTTP 429 for the rest of the minute. Tokens
do not need the `X-QM-CSRF` header (they are not cookie-borne). Cookie sessions still do.

## Types

Both types are default-deny: a route a token may use is listed in `crates/cellcored/src/tokens.rs`,
and a route nobody classified is refused (a test scans every route and fails on an unclassified one).

| Type | Can | Cannot |
|---|---|---|
| `read` (monitoring) | Only the `GET` routes in `READ_ALLOW`: status, telemetry, metrics (`/api/v1/metrics`), bootstrap (phone number masked), failover, cellular and dataplane status, VPN status, admin system/services/software/firewall/interface views, the keep-or-revert trial (`/api/v1/cellular/revert`) and safe mode (`/api/v1/system/safe-mode`) | Any mutation. The WebSocket. Everything in `READ_DENY`: audit log, events, `/api/v1/modem/secrets`, SMS, logs, processes, connections, neighbours, DHCP leases, the LAN client list, cellular profiles (APN credentials), OTA, cron, rc.local, feeds, notification settings, ACME, diagnostics snapshot. The config export with `?identifiers=1` |
| `rw` (operations) | Every `GET` a session can make, except the session-only routes below, plus the mutations in `RW_MUTATE`: radio (bands, mode, cell lock, MBN, tuning, scan, alignment), confirming or cancelling a radio trial, leaving safe mode, LAN, data usage, diagnostics, speed test, SMS, reboot, settings, ACME, config-backup preview/apply, failover and notification settings, dataplane, admin system/services/processes/firewall/interfaces/static routes/DHCP/diag, package list update, the AT console for non-dangerous lines, VPN service start/stop/remove and WARP connect/disconnect | The session-only routes below. The WebSocket |

## Session only (no token of any type)

Everything that controls credentials, runs code as root, or grants remote access that would outlive the
token's revocation needs an interactive login session:

- every method on: the root password (`/api/v1/system/password`), token management
  (`/api/v1/security/tokens`), root SSH access and authorized keys (`/api/v1/admin/access`), and the `/etc`
  backup archive and its restore (`/api/v1/admin/backup`);
- mutations of:
  - the IMEI edit, crontab, rc.local;
  - package feeds, installs, removals, and the daemon's self-upgrade;
  - OTA (`/api/v1/system/ota`, also downgrades) and every A/B firmware step (upload, inspect, flash, switch,
    confirm);
  - the first-run marker (`/api/v1/system/setup/complete`) and hardening (`/api/v1/security/harden`);
  - VPN package installs (`/api/v1/vpn/packages`, WARP and cloudflared install);
  - Tailscale login and settings (Tailscale SSH can be switched on there);
  - remote-access enrolment, new in 3.0.0: the cloudflared tunnel configuration
    (`/api/v1/vpn/cloudflared/config`), and WARP register, license, teams (Zero Trust organisation) and
    traffic policy (`/api/v1/vpn/warp/{register,license,teams,policy}`). These choose whose tunnel or
    organisation the gateway joins, and that access would survive revoking the token.

The session-only lists (`SESSION_ONLY`, `SESSION_ONLY_MUTATE`) are checked before the type rules and cannot be
overridden by them.

VPN (`/api/v1/vpn/...`, see `docs/WARP.md`): no VPN read ever returns a key, token, license or auth key, and the
Tailscale login link is withheld from `read` tokens because opening it adopts the node into the opener's tailnet.

## Safety interlocks

They apply to `rw` tokens exactly as to a browser, as payload fields:

- dangerous AT lines need `"confirm": true`;
- typed confirmations (HTTP 428 with a `confirm` phrase) must be echoed back;
- the failover guard needs `"force": true` (or `?force=true`) for disruptive actions while the
  modem carries failover traffic;
- confirming a radio trial while the link is down needs `"force": true` (HTTP 409 `link_down` otherwise);
- a config restore is refused outright while failover is active.

## Expiry and the clock

The modem has no battery-backed clock. Until it has synced its time, the wall clock is the date OpenWrt
restored at boot, or 1970. A clock that runs behind must not keep an expired token working, so expiry is checked
against the later of the current clock and the latest time the token store itself recorded with a valid clock
(any token's creation or last use). Time never runs backwards for expiry. A clock that is ahead can only make a
token expire early. A token with an expiry cannot be created before the clock is set: the request is refused with
a message to try again after time sync.

## Audit

Every mutating request made with a token is recorded in the audit log under the token's name. Token reads are
counted per token: count, errors, last route, peer and time. Repeated failed token logins are aggregated per peer.
Both counters are kept apart from the main log, so a polling dashboard cannot flush it.

## Migration

Tokens created by the first release stored a `scopes` list. On load they fail closed: any recognised legacy scope
(`read`, `metrics`, `ops`) becomes `read`, and unrecognised entries are dropped. Migration never grants `rw`; issue
a read-write token deliberately. The file is rewritten in the new format.

The config export's `identifiers` flag is enforced inside the export handler on the decoded query, so a read-only
token is refused SIM identifiers however the flag is encoded.

After a rollback to 2.1.1 the same token file is read under 2.1.1's much wider rules (see `docs/ROLLBACK.md`).
