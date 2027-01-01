-- CellCore Host Controller: Migration 001 (offline SQLite STRICT prototype).
-- Foreign keys MUST be enabled on the connection before applying this migration.

CREATE TEMP TABLE _fk_guard (v INTEGER) STRICT;
CREATE TEMP TRIGGER _fk_guard_check BEFORE INSERT ON _fk_guard
WHEN COALESCE((SELECT foreign_keys FROM pragma_foreign_keys()), 0) != 1
BEGIN
    SELECT RAISE(ABORT, 'PRAGMA foreign_keys must be ON before applying migration 001');
END;
INSERT INTO _fk_guard VALUES (1);
DROP TRIGGER _fk_guard_check;
DROP TABLE _fk_guard;

BEGIN;

CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL CHECK(applied_at >= 0)
) STRICT;

CREATE TABLE sites (
    site_id TEXT PRIMARY KEY CHECK(length(site_id) > 0 AND length(site_id) <= 64),
    name TEXT NOT NULL CHECK(length(name) > 0 AND length(name) <= 128),
    created_at INTEGER NOT NULL CHECK(created_at >= 0)
) STRICT;

CREATE TABLE viewers (
    viewer_id TEXT PRIMARY KEY CHECK(length(viewer_id) > 0 AND length(viewer_id) <= 64),
    site_id TEXT NOT NULL REFERENCES sites(site_id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('viewer', 'admin')),
    created_at INTEGER NOT NULL CHECK(created_at >= 0)
) STRICT;

CREATE TABLE devices (
    site_id TEXT NOT NULL REFERENCES sites(site_id) ON DELETE CASCADE,
    device_id TEXT NOT NULL CHECK(length(device_id) > 0 AND length(device_id) <= 64),
    enrolled_at INTEGER NOT NULL CHECK(enrolled_at >= 0),
    approved INTEGER NOT NULL CHECK(approved IN (0, 1)),
    revoked_at INTEGER CHECK(revoked_at IS NULL OR revoked_at >= 0),
    cert_fingerprint TEXT NOT NULL CHECK(length(cert_fingerprint) >= 16 AND length(cert_fingerprint) <= 128),
    last_seen INTEGER CHECK(last_seen IS NULL OR last_seen >= 0),
    PRIMARY KEY (site_id, device_id)
) STRICT;

CREATE TABLE observations (
    site_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK(epoch >= 1),
    seq INTEGER NOT NULL CHECK(seq >= 1),
    received_at INTEGER NOT NULL CHECK(received_at >= 0),
    incident_code INTEGER NOT NULL CHECK(incident_code IN (0, 1, 2)),
    drift INTEGER NOT NULL CHECK(drift IN (0, 1)),
    PRIMARY KEY (site_id, device_id, epoch, seq),
    FOREIGN KEY (site_id, device_id) REFERENCES devices(site_id, device_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX idx_observations_site_received
    ON observations(site_id, received_at);

CREATE TRIGGER observations_reject_update
BEFORE UPDATE ON observations
BEGIN
    SELECT RAISE(ABORT, 'observations are append-only: use ON CONFLICT DO NOTHING');
END;

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id TEXT NOT NULL CHECK(length(actor_id) > 0),
    role TEXT NOT NULL CHECK(role IN ('viewer', 'admin', 'system')),
    action TEXT NOT NULL CHECK(length(action) > 0),
    site_id TEXT,
    device_id TEXT,
    created_at INTEGER NOT NULL CHECK(created_at >= 0)
) STRICT;

INSERT INTO schema_migrations(version, applied_at) VALUES (1, 0);

COMMIT;
