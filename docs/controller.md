# Host controller: offline storage contract

> **Implementation status (7.0.0 verified):** `crates/cellcore-controller` is implemented as a standalone workspace member (`migrations/001.sql`, `tests/storage.sh`, and offline `ControllerStore` simulation), completely excluded from `cellcored` (`cargo tree --locked -p cellcored` has zero controller or SQLite dependencies). Verified with `sqlite3 3.46.1` (`storage.sh`: PASS) and `cargo test --locked -p cellcore-controller` (`3/3` PASS).

This is a SQLite prototype, not a controller service or an enrollment API.
Nothing installs on the modem. There is no network listener, sender, remote
command channel, credential store or automatic import.

Run `bash crates/cellcore-controller/tests/storage.sh` from the repository
root with a SQLite CLI supporting STRICT tables. The script uses synthetic
local IDs and temporary databases. It rejects a migration with foreign keys
disabled, checks scoped reads and cascading deletion, and restores a copy of
the database after a synthetic disconnect and retention pass.

## Import contract

- Enable and verify foreign keys on **every** connection before beginning a
  transaction. Migration 001 additionally checks its own connection. Apply
  it only to a fresh database. Roll back and close on any migration error.
- Site and device are local inventory keys. The authenticated host must
  select the site, device and viewer from trusted bindings. Never take a
  viewer from the report. The visible view is a join, not an access boundary.
  No external caller may submit SQL or read the database directly.
- An observation is unique by site, device, stream epoch and sequence.
  A stream starts at sequence 1. A missing predecessor indicates incomplete
  coverage, including data removed by retention, not a carrier outage.
  Replaying an identical observation must not refresh its receive time.
  Use INSERT with ON CONFLICT(site,device,epoch,seq) DO NOTHING. A trigger
  rejects changes to incident or drift under the same key. Never use REPLACE
  or UPDATE to refresh receipt time. The importer must report conflicts.
- Receive time is host time in seconds. Incident codes are 0 (unknown),
  1 (open), 2 (closed). Drift is a Boolean difference from an approved
  baseline; never infer a match if the comparison is missing. Do not put
  identifiers from the SIM, subscriber data, locations, endpoints, raw
  events, credentials or configuration values into these fields.

## Limits

The virtual workload exercises 100 devices at one report per minute for
one hour, followed by 1,440 absent reports per device and a replayed
reconnect. It measures SQLite behavior only. It does not test network
recovery, authorization, rate limits, clock trust or production retention.
Deleting a site cascades through the current tables, not historical backups.
Keep the preview excluded from release until a separate host executable,
bounded ingestion, roles, audit, opt-out, deletion and restore procedures
are tested. Connected enrollment additionally requires approval, per-device
mutual TLS, revocation and rotation. Local recovery must remain independent.
