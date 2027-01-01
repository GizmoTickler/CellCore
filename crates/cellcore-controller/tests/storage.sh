#!/usr/bin/env bash
# Offline SQLite storage contract verification for cellcore-controller.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MIG="$ROOT/crates/cellcore-controller/migrations/001.sql"

if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "sqlite3 CLI is required for storage.sh" >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# 1. Verify STRICT table support and that migration 001 fails when foreign_keys = OFF.
db_bad="$tmp/bad_fk.db"
if sqlite3 "$db_bad" < <(printf 'PRAGMA foreign_keys = OFF;\n'; cat "$MIG") 2>/dev/null; then
  echo "ERROR: migration 001 succeeded with PRAGMA foreign_keys = OFF" >&2
  exit 1
fi

# 2. Apply migration 001 with PRAGMA foreign_keys = ON.
db="$tmp/controller.db"
sqlite3 "$db" < <(printf 'PRAGMA foreign_keys = ON;\n'; cat "$MIG")

# 3. Populate two sites, viewers, devices, and verify ON CONFLICT DO NOTHING + immutable trigger.
sqlite3 "$db" <<'SQL'
PRAGMA foreign_keys = ON;
INSERT INTO sites(site_id, name, created_at) VALUES
  ('site-a', 'Alpha', 1000),
  ('site-b', 'Beta', 1000);

INSERT INTO viewers(viewer_id, site_id, role, created_at) VALUES
  ('v-a', 'site-a', 'viewer', 1000),
  ('v-b', 'site-b', 'viewer', 1000);

INSERT INTO devices(site_id, device_id, enrolled_at, approved, revoked_at, cert_fingerprint, last_seen) VALUES
  ('site-a', 'dev-1', 1000, 1, NULL, 'fp-sha256-0000000000000001', 1060),
  ('site-b', 'dev-2', 1000, 1, NULL, 'fp-sha256-0000000000000002', 1060);

INSERT INTO observations(site_id, device_id, epoch, seq, received_at, incident_code, drift) VALUES
  ('site-a', 'dev-1', 1, 1, 1060, 0, 0),
  ('site-a', 'dev-1', 1, 2, 1120, 1, 1),
  ('site-b', 'dev-2', 1, 1, 1060, 2, 0);

-- Duplicate replay must NOT refresh received_at:
INSERT INTO observations(site_id, device_id, epoch, seq, received_at, incident_code, drift)
VALUES ('site-a', 'dev-1', 1, 1, 9999, 0, 0)
ON CONFLICT(site_id, device_id, epoch, seq) DO NOTHING;
SQL

recv_at="$(sqlite3 "$db" "SELECT received_at FROM observations WHERE site_id='site-a' AND device_id='dev-1' AND epoch=1 AND seq=1;")"
if [ "$recv_at" != "1060" ]; then
  echo "ERROR: duplicate replay modified received_at ($recv_at != 1060)" >&2
  exit 1
fi

# 4. Update trigger must reject changes under an existing observation key.
if sqlite3 "$db" "PRAGMA foreign_keys = ON; UPDATE observations SET incident_code=2 WHERE site_id='site-a' AND seq=1;" 2>/dev/null; then
  echo "ERROR: UPDATE on observations was not rejected by trigger" >&2
  exit 1
fi

# 5. Scoped viewer read returns only that viewer's site.
scoped_cnt="$(sqlite3 "$db" "SELECT COUNT(*) FROM observations o JOIN viewers v ON v.site_id = o.site_id WHERE v.viewer_id = 'v-a';")"
if [ "$scoped_cnt" != "2" ]; then
  echo "ERROR: scoped viewer count expected 2, got $scoped_cnt" >&2
  exit 1
fi

# 6. Backup before retention/cascade delete and restore verification.
backup="$tmp/controller.backup.db"
sqlite3 "$db" ".backup '$backup'"

# Retention pass + cascade delete of site-a.
sqlite3 "$db" <<'SQL'
PRAGMA foreign_keys = ON;
DELETE FROM observations WHERE received_at < 1100;
DELETE FROM sites WHERE site_id = 'site-a';
SQL

after_del="$(sqlite3 "$db" "SELECT COUNT(*) FROM observations WHERE site_id='site-a';")"
if [ "$after_del" != "0" ]; then
  echo "ERROR: cascade delete left $after_del rows for site-a" >&2
  exit 1
fi

# Restore from backup and confirm site-a rows are intact.
restored="$tmp/controller.restored.db"
cp -f "$backup" "$restored"
restored_cnt="$(sqlite3 "$restored" "SELECT COUNT(*) FROM observations WHERE site_id='site-a';")"
if [ "$restored_cnt" != "2" ]; then
  echo "ERROR: restored backup expected 2 rows for site-a, got $restored_cnt" >&2
  exit 1
fi

echo "cellcore-controller storage.sh: PASS"
