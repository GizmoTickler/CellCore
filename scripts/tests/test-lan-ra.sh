#!/usr/bin/env bash
# Runs cellcored's LAN services (IPv6 announcements, DHCP, passthrough) against a real Linux host, inside
# private user and network namespaces: nothing on this machine is touched.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export CELLCORE_NETNS_TEST=1
cargo test --locked -p cellcored --no-run
for t in a_linux_host_configures_itself a_linux_host_gets_and_keeps_an_address the_hardware_is_told_in_the_order_it_needs; do
  unshare --user --map-root-user --net \
    cargo test --locked -p cellcored "$t" -- --ignored --nocapture --test-threads=1
done
