#!/usr/bin/env bash
# Inclusive budgets. CI builds the two artifacts in separate jobs.
set -euo pipefail
cd "$(dirname "$0")/../.."
mode=${1:---strict}
case "$mode" in
  --strict|--fixtures|--daemon|--web|--web-observe|--limits) ;;
  *) echo "usage: $0 [--strict|--fixtures|--daemon|--web|--limits]" >&2; exit 2 ;;
esac

within_budget() {
  case "$1" in
    daemon) (( $2 <= 12582912 )) ;;
    web) (( $2 <= 655360 )) ;;
    *) return 2 ;;
  esac
}
if [[ "$mode" == --limits ]]; then
  for pair in daemon:12582912 web:655360; do
    kind=${pair%:*}
    limit=${pair#*:}
    within_budget "$kind" "$limit"
    if within_budget "$kind" "$((limit + 1))"; then
      echo "$kind accepted over-budget artifact" >&2
      exit 1
    fi
    echo "$kind: accepted $limit bytes; rejected $((limit + 1))"
  done
  exit 0
fi

python3 - "${V7_MANIFEST:-tests/fixtures/v7/manifest.json}" <<'PY'
import json
import sys

# Independent service expectations, never inferred from the v6 metric.
expected = {
    "no-sim": ("modem", ["unavailable"]),
    "idle-standby": ("router", ["standby"]),
    "active-failover": ("client", ["serving"]),
    "connected-unknown-v4": ("modem", ["unknown"]),
    "nat-to-passthrough": ("client", ["nat-serving", "passthrough-unverified"]),
    "dns-only-failure": ("client", ["dns-failed"]),
    "handover": ("client", ["serving", "interrupted", "serving"]),
    "process-restart": ("modem", ["serving", "unknown"]),
}

def require(ok, reason):
    if not ok:
        sys.exit("invalid baseline: " + reason)

with open(sys.argv[1], encoding="utf-8") as stream:
    cases = json.load(stream)
require(isinstance(cases, list) and len(cases) == len(expected), "expected eight cases")
for case in cases:
    require(set(case) == {"case", "vantage", "frames"}, "case fields")
    name = case["case"]
    require(name in expected, "duplicate or unknown case")
    vantage, outcomes = expected.pop(name)
    frames = case["frames"]
    require(case["vantage"] == vantage and isinstance(frames, list) and len(frames) == len(outcomes), name)
    previous = -1
    for i, frame in enumerate(frames):
        require(set(frame) == {"generation", "offset_ms", "connected", "probe", "legacy", "service"}, name)
        gen, at = frame["generation"], frame["offset_ms"]
        changes = name in ("process-restart", "nat-to-passthrough")
        require(type(gen) is int and gen == (i + 1 if changes else 1), name + ": generation")
        require(type(at) is int and at > previous, name + ": monotonic offset")
        previous = at
        outcome = outcomes[i]
        require(frame["service"] == outcome, name + ": service")
        require(frame["connected"] is (name != "no-sim"), name + ": connection")
        probe = None if outcome in ("unknown", "unavailable", "passthrough-unverified") else outcome != "interrupted"
        require(frame["probe"] is probe, name + ": probe")
        require(type(frame["legacy"]) is int and frame["legacy"] == int(probe if probe is not None else frame["connected"]), name + ": legacy")
print("v7 baseline: 8 fixtures validated")
PY
[[ "$mode" != --fixtures ]] || exit 0

bin=target/aarch64-unknown-linux-musl/release/cellcored
if [[ "$mode" != --web && "$mode" != --web-observe ]]; then
  test -s "$bin"
  bytes=$(stat -c %s "$bin")
  echo "cellcored: $bytes bytes"
  within_budget daemon "$bytes"
  file "$bin" | grep -E 'ELF .*ARM aarch64.*(statically linked|static-pie linked)'
  [[ "$mode" != --daemon ]] || exit 0
else
  # The frontend job only stages www; the actual executable is checked in --daemon.
  bin=/bin/true
fi

source scripts/lib/release-lib.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rl_stage_package "$PWD" "$bin" dist "$tmp/pkg"
www="$tmp/pkg/root/www"
test -s "$www/login.html"
test -n "$(find "$www" -type f -name '*.js.br' -size +0c -print -quit)"
test -n "$(find "$www" -type f -name '*.css.br' -size +0c -print -quit)"
if find "$www" -type f -iname '*.map*' -print -quit | grep -q .; then
  echo "source map in staged web" >&2
  exit 1
fi
web=$(find "$www" -type f -printf '%s\n' | awk '{n += $1} END {print n}')
echo "staged /www: $web bytes (budget <= 655360)"
within_budget web "$web"
