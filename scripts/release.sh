#!/usr/bin/env bash
# CellCore release: build and sign, publish to a channel, upgrade a modem.
#
#   scripts/release.sh build   <version> [--skip-rust]
#   scripts/release.sh publish <staging|production> <version>
#   scripts/release.sh deploy  <staging|production> <version>
#
# <version> is the package version, for example 2.1.2-1. It is never written
# by this script: Cargo.toml, Cargo.lock, package.json, package-lock.json,
# CONTROL/control and CHANGELOG.md are bumped in an ordinary commit first, and
# `build` refuses to continue unless they all agree.
#
# Order of a release (docs/RELEASING.md has the detail):
#   build               tests, audits, cross build, package, sign; one local
#                       commit containing the new signed feed/
#   publish staging     push that commit to the `staging` branch and wait
#                       until the staging feed URL serves the signed index
#   deploy staging      upgrade the QA modem from the staging feed and wait
#                       for it to report the new version
#   publish production  only while the QA modem runs the new version: push to
#                       `main`, wait until the production feed URL serves it
#   deploy production   upgrade the production modem and wait for it
#
# The two channels are different feed URLs, so nothing reaches a production
# device (or its "Check for updates" button) before QA has run it.
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:/usr/local/bin:$PATH"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# shellcheck source=scripts/lib/release-lib.sh
. "$ROOT/scripts/lib/release-lib.sh"

TARGET="aarch64-unknown-linux-musl"
BIN="$ROOT/target/$TARGET/release/cellcored"
SIGNING_KEY_REF="op://Infrastructure/SDXPINN-opkg-usign/credential"
STAGING_SSH="${CELLCORE_STAGING_SSH:-root@192.168.228.1}"
PRODUCTION_SSH="${CELLCORE_PRODUCTION_SSH:-root@192.168.224.1}"

usage() {
  sed -n '2,7p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

step() { printf '\n==> %s\n' "$*"; }

# Host keys must already be in known_hosts: a release never trusts a key it
# sees for the first time.
remote() { # <user@host> <command>
  ssh -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 "$1" "$2"
}

channel_ssh() {
  case "$1" in
    staging) echo "$STAGING_SSH" ;;
    production) echo "$PRODUCTION_SSH" ;;
  esac
}

verify_local_feed() { # <version>: feed/ holds this release, signed by the feed key
  local version="$1" usign ipk want got
  usign="$(rl_resolve_usign "$ROOT")"
  "$usign" -V -m "$ROOT/feed/Packages" -x "$ROOT/feed/Packages.sig" -p "$ROOT/feed/usign.pub" ||
    rl_die "feed/Packages.sig does not verify against feed/usign.pub"
  [ "$(rl_index_version "$ROOT/feed/Packages")" = "$version" ] ||
    rl_die "feed/Packages offers $(rl_index_version "$ROOT/feed/Packages"), not $version (run build first)"
  ipk="$ROOT/feed/${RL_PKG}_${version}_${RL_ARCH}.ipk"
  [ -s "$ipk" ] || rl_die "missing $ipk"
  want="$(rl_index_sha256 "$ROOT/feed/Packages" "${ipk##*/}")"
  got="$(rl_sha256 "$ipk")"
  [ -n "$want" ] && [ "$want" = "$got" ] || rl_die "feed/Packages does not record the SHA-256 of ${ipk##*/}"
  local bundle="$ROOT/feed/$(rl_bundle_name "$version")"
  if [ -f "$bundle" ]; then
    rl_verify_bundle_sig "$bundle" "$usign" "$ROOT/feed/usign.pub" || return 1
  fi
}

staging_runs() { # <version>: the QA modem answers healthy on this version
  remote "$STAGING_SSH" "cellctl verify --expect-version '$1' --timeout 6"
}

cmd_build() {
  local version="${1:-}" skip_rust=0 arg
  [ -n "$version" ] || usage
  shift
  for arg in "$@"; do
    case "$arg" in
      --skip-rust) skip_rust=1 ;;
      --deploy) rl_die "--deploy is gone: use 'publish' and 'deploy' per channel (see the header of this script)" ;;
      *) rl_die "unknown flag: $arg" ;;
    esac
  done

  step "[1/8] Preflight"
  rl_check_versions "$ROOT" "$version"
  rl_tree_clean "$ROOT"
  [ "$(git rev-parse --abbrev-ref HEAD)" = "main" ] || rl_die "releases are built on main"
  for tool in cargo npm python3 git op cargo-deny; do
    command -v "$tool" >/dev/null 2>&1 || rl_die "required tool not found: $tool"
  done
  local usign
  usign="$(rl_resolve_usign "$ROOT")"
  # Same inputs, same package: file times inside the .ipk come from the commit.
  SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
  export SOURCE_DATE_EPOCH

  step "[2/8] Dependency audit"
  cargo deny --locked check advisories licenses bans sources
  npm ci
  npm audit --omit=dev --audit-level=high

  if [ "$skip_rust" -eq 0 ]; then
    step "[3/8] Rust tests, clippy, cross build"
    cargo test --workspace --locked
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo build --release --target "$TARGET" --locked -p cellcored
  else
    step "[3/8] Reusing the existing cross build (--skip-rust)"
    rl_binary_is_fresh "$BIN" "$ROOT"
  fi
  rl_check_binary "$BIN" "$version"

  step "[4/8] Script, feed-tool and frontend tests"
  scripts/ci/check-shell.sh
  scripts/ci/check-versions.sh
  cargo build --locked -p cellcored
  CELLCORE_BIN="$ROOT/target/debug/cellcored" bash scripts/tests/test-ssh.sh
  python3 scripts/tests/test_feed_tools.py
  bash scripts/tests/test-release.sh
  bash scripts/tests/test-install.sh
  bash scripts/tests/test-flash-and-bootstrap.sh
  npm test

  step "[5/8] Frontend build"
  npm run build

  step "[6/8] Package"
  local work keyfile
  work="$(mktemp -d)"
  keyfile="$(mktemp)"
  # shellcheck disable=SC2064
  trap "shred -u '$keyfile' 2>/dev/null || rm -f '$keyfile'; rm -rf '$work' '$ROOT/feed.new' '$ROOT/feed.old'" EXIT
  rl_stage_package "$ROOT" "$BIN" "$ROOT/dist" "$work/pkg"
  python3 scripts/feed/build_ipk.py "$work/pkg" --out "$work/out"
  local ipk="$work/out/${RL_PKG}_${version}_${RL_ARCH}.ipk"
  [ -s "$ipk" ] || rl_die "build_ipk.py did not produce ${ipk##*/}"

  # The feed is rebuilt and signed in a scratch copy. feed/ in the checkout
  # changes only after the signature verifies, so a failure on the way leaves
  # the tree exactly as it was.
  step "[7/8] Feed index and signature (scratch copy)"
  cp -a "$ROOT/feed" "$work/feed"
  chmod 600 "$keyfile"
  op read "$SIGNING_KEY_REF" > "$keyfile"
  local bundle_name bundle
  bundle_name="$(rl_bundle_name "$version")"
  python3 scripts/feed/build_bundle.py "$work/pkg" --out "$work/out" --init-dir "$ROOT/packaging/init" --usign "$usign" --usign-key "$keyfile"
  bundle="$work/out/$bundle_name"
  [ -s "$bundle" ] || rl_die "build_bundle.py did not produce $bundle_name"
  # The previous release (N-1) stays in the signed index and universal bundle
  # beside this one, so a verified rollback can name it (cellctl upgrade --yes
  # --allow-downgrade --version <N-1>, or DOWNGRADE in the console).
  python3 scripts/feed/build_feed.py --prune-missing --keep-previous "$RL_PKG" --bundle "$bundle" "$work/feed" "$ipk"
  "$usign" -S -m "$work/feed/Packages" -s "$keyfile" -x "$work/feed/Packages.sig"
  shred -u "$keyfile" 2>/dev/null || rm -f "$keyfile"
  "$usign" -V -m "$work/feed/Packages" -x "$work/feed/Packages.sig" -p "$ROOT/feed/usign.pub" ||
    rl_die "the new index does not verify against feed/usign.pub; feed/ was not changed"
  rl_verify_bundle_sig "$work/feed/$bundle_name" "$usign" "$ROOT/feed/usign.pub" ||
    rl_die "the new universal bundle does not verify against feed/usign.pub; feed/ was not changed"
  [ "$(rl_index_version "$work/feed/Packages")" = "$version" ] ||
    rl_die "the new index does not offer $version; feed/ was not changed"
  echo "Signed index offers ${RL_PKG}: $(rl_index_versions "$work/feed/Packages" | tr '\n' ' ')"
  [ "$(rl_index_versions "$work/feed/Packages" | wc -l)" -ge 2 ] ||
    echo "release: WARNING: no previous ${RL_PKG} version is kept in the index (first release, or its ipk is missing from feed/)" >&2

  step "[8/8] Install the signed feed into the checkout and commit it"
  rm -rf "$ROOT/feed.new" "$ROOT/feed.old"
  cp -a "$work/feed" "$ROOT/feed.new"
  mv "$ROOT/feed" "$ROOT/feed.old"
  mv "$ROOT/feed.new" "$ROOT/feed"
  rm -rf "$ROOT/feed.old"
  verify_local_feed "$version"
  git add -A feed
  git commit -m "release: ${RL_PKG} ${version}"

  cat <<EOF

Built and signed ${RL_PKG} ${version} (commit $(git rev-parse --short HEAD), not pushed).
  install.sh SHA-256 for the release notes: $(rl_sha256 "$ROOT/install.sh")
Next:
  scripts/release.sh publish staging ${version}
  scripts/release.sh deploy  staging ${version}
  scripts/release.sh publish production ${version}
  scripts/release.sh deploy  production ${version}
EOF
}

cmd_publish() {
  local channel="${1:-}" version="${2:-}" branch url
  [ -n "$channel" ] && [ -n "$version" ] || usage
  branch="$(rl_channel_branch "$channel")"
  url="$(rl_feed_url "$channel")"

  step "Preflight"
  rl_check_versions "$ROOT" "$version"
  rl_tree_clean "$ROOT"
  verify_local_feed "$version"

  if [ "$channel" = "production" ]; then
    step "QA gate: the staging modem must be running ${version}"
    staging_runs "$version" ||
      rl_die "the staging modem ($STAGING_SSH) is not healthy on ${version}; run 'deploy staging ${version}' first"
    step "Pushing $(git rev-parse --short HEAD) to origin/${branch}"
    git push origin "HEAD:refs/heads/${branch}"
  else
    step "Pushing $(git rev-parse --short HEAD) to origin/${branch}"
    git push --force-with-lease origin "HEAD:refs/heads/${branch}"
  fi

  step "Waiting until ${url} serves the signed index"
  rl_wait_published "$url" "$ROOT/feed" 900 15
  echo "Published ${version} on the ${channel} channel."
}

cmd_deploy() {
  local channel="${1:-}" version="${2:-}" host url verify_flags tries
  [ -n "$channel" ] && [ -n "$version" ] || usage
  rl_channel_branch "$channel" >/dev/null
  rl_pkg_version_ok "$version"
  url="$(rl_feed_url "$channel")"
  host="$(channel_ssh "$channel")"
  verify_flags="--expect-version '$version' --timeout 6"
  [ "$channel" = "production" ] && verify_flags="$verify_flags --expect-wan 1"

  step "Preflight"
  verify_local_feed "$version"
  rl_wait_published "$url" "$ROOT/feed" 60 10
  if [ "$channel" = "production" ]; then
    staging_runs "$version" ||
      rl_die "the staging modem ($STAGING_SSH) is not healthy on ${version}; production is not upgraded before QA"
  fi
  # The modem must be subscribed to the channel being deployed.
  remote "$host" "grep -qxF 'src/gz CellCore-repo ${url}' /etc/opkg/customfeeds.conf" ||
    rl_die "$host does not use ${url} as its CellCore-repo feed (/etc/opkg/customfeeds.conf)"

  step "Upgrading ${host} to ${version}"
  # The gateway serves this SSH connection from the daemon being upgraded, so
  # ssh ends with 255 when it restarts while the upgrade itself carries on. Then
  # wait for its own final record too: the new version already answers while
  # the health gate can still roll it back.
  local rc=0 finished=true
  remote "$host" "cellctl upgrade --check && cellctl upgrade --yes" || rc=$?
  case "$rc" in
    0) ;;
    255)
      echo "The connection closed during the upgrade; waiting for its result."
      finished="grep '\"target\":\"${version}\"' /tmp/cellcore/ota-upgrade.json | grep -q '\"state\":\"succeeded\"'"
      ;;
    *) rl_die "the upgrade of $host failed (exit $rc)" ;;
  esac

  step "Waiting for ${host} to report ${version}"
  tries=0
  until remote "$host" "$finished && cellctl verify $verify_flags"; do
    tries=$((tries + 1))
    [ "$tries" -lt 40 ] || rl_die "$host did not report healthy on ${version} within about 10 minutes; check 'cellctl upgrade --check' and the OTA status on the device"
    sleep 15
  done
  echo "${host} runs ${version}."
}

case "${1:-}" in
  build) shift; cmd_build "$@" ;;
  publish) shift; cmd_publish "$@" ;;
  deploy) shift; cmd_deploy "$@" ;;
  *) usage ;;
esac
