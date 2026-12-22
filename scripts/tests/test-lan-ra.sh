#!/usr/bin/env bash
# Runs cellcored's LAN IPv6 announcements against a real Linux host, inside
# private user and network namespaces: nothing on this machine is touched.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export CELLCORE_NETNS_TEST=1
cargo test --locked -p cellcored --no-run
exec unshare --user --map-root-user --net \
  cargo test --locked -p cellcored a_linux_host_configures_itself -- --ignored --nocapture --test-threads=1
