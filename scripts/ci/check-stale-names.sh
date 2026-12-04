#!/usr/bin/env bash
# The product was renamed from QuecManager to CellCore. The old name is still
# needed where it migrates an old install or is part of an interface other
# systems read (scripts/ci/stale-names.allow lists those files and why).
# Anywhere else it is a leftover, and this check fails on it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
ALLOW="scripts/ci/stale-names.allow"

allowed="$(grep -v '^[[:space:]]*\(#\|$\)' "$ALLOW" | awk '{print $1}' | sort -u)"
found="$(git grep -I -i -l 'quecmanager' -- . ":!$ALLOW" ':!scripts/ci/check-stale-names.sh' | sort -u)"

unexpected="$(comm -23 <(printf '%s\n' "$found") <(printf '%s\n' "$allowed") | sed '/^$/d')"
unused="$(comm -13 <(printf '%s\n' "$found") <(printf '%s\n' "$allowed") | sed '/^$/d')"

status=0
if [ -n "$unexpected" ]; then
  echo "The old product name appears in files that are not on the allowlist:" >&2
  while IFS= read -r f; do
    git grep -I -i -n 'quecmanager' -- "$f" | head -n 5 >&2
  done <<< "$unexpected"
  echo "Rename it, or add the file to $ALLOW with the reason." >&2
  status=1
fi
if [ -n "$unused" ]; then
  echo "Allowlisted files that no longer contain the old name (remove them from $ALLOW):" >&2
  printf '  %s\n' "$unused" >&2
  status=1
fi
[ "$status" -ne 0 ] || echo "stale names: $(printf '%s\n' "$found" | sed '/^$/d' | wc -l) allowlisted files, nothing new"
exit "$status"
