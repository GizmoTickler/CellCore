#!/usr/bin/env bash
# The version is stated in six places (Cargo.toml, Cargo.lock, package.json,
# package-lock.json, CONTROL/control, CHANGELOG.md); they must agree. The committed feed must not
# be ahead of the source, and README must carry the hash of install.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/release-lib.sh
. "$ROOT/scripts/lib/release-lib.sh"

control="$(rl_control_version "$ROOT")"
rl_check_versions "$ROOT" "$control"
echo "versions agree: $control"

feed="$(rl_index_version "$ROOT/feed/Packages")"
newest="$(printf '%s\n%s\n' "$feed" "$control" | sort -V | tail -n 1)"
[ "$newest" = "$control" ] || rl_die "feed/Packages offers $feed, which is newer than the source ($control)"
ipk="$ROOT/feed/${RL_PKG}_${feed}_${RL_ARCH}.ipk"
[ "$(rl_index_sha256 "$ROOT/feed/Packages" "${ipk##*/}")" = "$(rl_sha256 "$ipk")" ] ||
  rl_die "feed/Packages does not record the SHA-256 of ${ipk##*/}"
echo "feed offers $feed and records the hash of its ipk"

want="$(rl_sha256 "$ROOT/install.sh")"
grep -qF "$want  install.sh" "$ROOT/README.md" ||
  rl_die "README.md does not carry the SHA-256 of install.sh ($want); update the install section"
echo "README carries the install.sh hash"
