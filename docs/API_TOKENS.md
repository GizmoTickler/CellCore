# Scoped API Tokens & TOTP Step-Up MFA

CellCore provides three default-deny Bearer token tiers for automation, Prometheus scraping, and paired upstream router observations (`crates/cellcored/src/tokens.rs`), paired with interactive browser-session isolation and optional RFC 6238 **TOTP step-up MFA** (`crates/cellcored/src/totp.rs`).

---

## Bearer API Tokens

Manage tokens in **Vault & OS › Security & Access › API Tokens** (`#/appliance`) or inspect via `cellctl tokens --json`. Token management itself is strictly **browser-session-only** — an API token can never create, list, or revoke tokens.

```http
Authorization: Bearer qmt_<16 hex id>_<64 hex secret>
```

- **Storage & hashing:** Only `sha256(token)` is persisted in `/etc/cellcore/api_tokens.json` (`0600`); the 85-character plaintext token is returned once on creation.
- **Bounds & expiry:** Up to 16 active tokens with unique names (`<= 40` chars). Expiry spans `1..=3650` days; `rw` tokens default to **90 days** when omitted, while `read` tokens default to non-expiring.
- **Brute-force & flash-wear protection:** Constant-time digest comparison; `> 10` failed token attempts from a peer IP within `60 s` return HTTP `429`. Last-used metadata flushes to volatile `/tmp/cellcore/token_usage.json` at most every 5 minutes (zero `/etc` flash writes on polling reads).
- **Password change:** `POST /api/v1/system/password` revokes every API token. `tokenRevocationPersisted: false` plus a `warning` in the (still successful) response means the tokens are dead now, but the token file could not be updated and a restart may load them again.
- **Streams:** `GET /api/v1/dataplane/phy-capacity/stream` ends as soon as the token (or browser session) that opened it is revoked, and within 60 s of its expiry.
- **CSRF separation:** Bearer tokens are header-authenticated and exempt from `X-QM-CSRF`; cookie-borne browser sessions always enforce `X-QM-CSRF`.

---

## Default-Deny Route Classification

Every HTTP route in `cellcored` must be explicitly classified in `tokens.rs` — an automated route-scan unit test fails CI if any registered route is left unclassified.

| Tier | Allowed | Denied |
|---|---|---|
| `read` (monitoring) | Only `GET` routes in `READ_ALLOW`: `/api/v1/metrics`, RF/modem telemetry, proactive PHY capacity (`/api/v1/dataplane/phy-capacity` + SSE stream), bootstrap (MSISDN masked), `cellular/capabilities` (IMEI masked), `cellular/tower-finder` (no `home`, `gnssOrigin`, `activeTarget`, or coordinates in `cellmapperUrl`), `network/lan` (no ARP clients, `tailscale.loginUrl` null), failover, cellular/dataplane/shaper/CLAT/slices/VPN status, keep-or-revert trial status, and safe-mode status | All mutations (`POST`/`PUT`/`DELETE`), `/api/v1/ws` WebSocket, and `READ_DENY`: audit log, events, `/api/v1/modem/secrets`, SMS, USSD, eSIM ICCIDs, GNSS coordinates, logs, processes, DHCP leases, LAN client inventory, APN credentials, OTA, ACME, notifications, and `?identifiers=1` backup export |
| `rw` (operations) | Every `GET` a browser session can call (except `SESSION_ONLY`), plus operational mutations in `RW_MUTATE`: radio bands/mode/cell-lock/MBN/tuning/scan/align, trial confirm/cancel, eSIM profile download/enable/disable/nickname/delete, GNSS, USSD, SMS, LAN/DHCPv4/IPPT, `table inet cellcore` firewall, UL shaper, 464XLAT CLAT, Multi-PDN slices, ConfigFS USB3 mode, non-dangerous AT commands, speedtest, LinkWatch, ACME config/issue, notifications, config-backup preview/apply, safe-mode exit, and reboot | `SESSION_ONLY`, `SESSION_ONLY_MUTATE`, and `REPORTER_ONLY_MUTATE` (`/api/v1/assurance/observations`) routes, plus `/api/v1/ws` |
| `reporter` (upstream router) | Only `GET /api/v1/assurance/router` and `POST /api/v1/assurance/observations` (paired upstream router downstream observation reports) | All other `GET`s, all other mutations, and `/api/v1/ws` |

---

## Browser-Session-Only Boundaries (`SESSION_ONLY` & `SESSION_ONLY_MUTATE`)

Checked **before** token-tier rules and never overridable by any `read` or `rw` token, preventing a leaked automation token from escalating to root execution or establishing persistent backdoor access that survives token revocation:

- **`SESSION_ONLY` (all HTTP methods blocked for tokens):**
  - `/api/v1/auth/totp` (TOTP enrollment, status, verification, recovery codes, disable)
  - `/api/v1/system/password` (root password rotation)
  - `/api/v1/security/tokens` (API token lifecycle)
  - `/api/v1/admin/access` (SSH settings and `authorized_keys`)
- **`SESSION_ONLY_MUTATE` (all mutations blocked for tokens):**
  - `/api/v1/auth/logout`, `/api/v1/system/setup/complete`, `/api/v1/security/harden`
  - `/api/v1/modem/imei` (NV 550 IMEI write)
  - `/api/v1/system/ota` (signed `.ipk` / `--bundle` self-upgrade and `N-1` downgrade)
  - `/api/v1/system/firmware-ab/{upload,inspect,flash,switch,confirm}` (Zero-USB A/B partition flashing)
  - `/api/v1/vpn/packages`, `/api/v1/vpn/warp/{install,register,license,teams,policy}`, `/api/v1/vpn/cloudflared/{install,config}`, `/api/v1/vpn/tailscale/{login,settings}`
  - `/api/v1/vpn/wireguard`, `/api/v1/vpn/wireguard/{id}`, `/api/v1/vpn/wireguard/{id}/toggle` (kernel WireGuard `wg0..wg3` peer/key enrollment)

No VPN `GET` endpoint ever returns private keys, preshared keys, `wgcf` tokens, WARP+ licenses, Zero Trust tokens, or Tailscale auth keys (`read` tokens also omit the interactive Tailscale login URL, here and in `GET /api/v1/network/lan`).

---

## Optional RFC 6238 TOTP Step-Up MFA (`totp.rs`)

Operators can enroll an authenticator app in **Vault & OS › Security & Access › Step-Up MFA** (`/api/v1/auth/totp`, `cellctl totp --json`):

- **Cryptography & replay defense:** Pure-Rust `ring::hmac` (`HMAC-SHA1` default or `HMAC-SHA256`), 6 digits, 30-second step (`±1` step clock-skew tolerance), strict monotonic `last_used_step` replay rejection, and **8 single-use SHA-256-hashed recovery codes** persisted `0600` in `/etc/cellcore/totp.json`.
- **High-impact step-up enforcement:** When TOTP is armed (`enabled: true`), high-impact mutations require either a valid `X-CellCore-Totp` code header (6-digit TOTP or unused recovery code) or an already-elevated browser session (`10-minute` TTL after step-up verification):
  - `POST /api/v1/modem/imei`
  - `POST /api/v1/modem/at`
  - `POST /api/v1/system/firmware-ab/flash`
  - `POST /api/v1/system/firmware-ab/switch`
  - `POST /api/v1/system/ota` (every action, including `check` and downgrade)
  - `POST /api/v1/admin/access/keys` and `POST /api/v1/admin/access/dropbear` (root SSH; removing a key needs no code)
  - `POST /api/v1/security/tokens` (creating a token; revoking one needs no code)
  - `POST /api/v1/vpn/tailscale/{login,settings}` and `POST /api/v1/vpn/cloudflared/config`
  - `GET /api/v1/system/config-backup/export` when `secrets` is on (`1`, `true`, `yes`, `on`); the default redacted export needs no code
- **Guess throttling:** Wrong codes are counted once for the whole device, across sessions, tokens, and addresses, on the step-up header, `/auth/totp/verify`, and `/auth/totp/disable`. The 5th wrong code in a row locks code checks for 30 s, and each further one doubles that up to 15 minutes. A right code, or an hour without a wrong one, resets it. While locked, a request that carries a code gets HTTP `429` with `Retry-After` and `{"status":"error","code":"totp_locked","retryAfterSecs":N,"error":"..."}`; `GET /auth/totp/status` reports `lockedForSecs`. Password login, already elevated sessions, routes without step-up, and `cellctl` on the device are unaffected, and a daemon restart clears the lock.
- Missing or expired elevation (or a wrong code) returns HTTP `403` (`error: "totp_required"`), prompting Orbital Glass Studio v2's `InspectorSheet` step-up drawer automatically.

---

## Clock Monotonicity, Interlocks & Audit

- **Battery-less RTC guard:** SDX75/X72/X65 modems lack a battery-backed RTC at cold boot. Token expiry evaluates against `max(system_clock, max_recorded_token_timestamp)` so an unsynced boot clock never resurrects an expired token, and creating a time-bounded token is refused until NTP/GNSS/NITZ time sync completes.
- **Safety interlocks on `rw` tokens:** Dangerous AT commands (`"confirm": true`), typed HTTP `428` confirmation phrases, failover protection (`"force": true`), and `link_down` radio trial overrides apply identically to `rw` tokens and interactive sessions.
- **Audit isolation:** Every token mutation logs to the persistent audit log under the token's name; read counters (`count`, `errors`, `lastRoute`, `peer`, `at`) aggregate separately in memory/tmpfs so Prometheus scrapes never churn flash or evict audit history.
