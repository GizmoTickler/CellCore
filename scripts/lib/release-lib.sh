#!/usr/bin/env bash
# Checks shared by scripts/release.sh and the CI scripts. Sourced, never run.
# Every function is side-effect free except rl_wait_published (network read
# through rl_fetch) and is covered by scripts/tests/test-release.sh.

RL_PKG="sdxpinn-cellcore"
RL_ARCH="sdxpinn"
RL_BUNDLE_ARCH="aarch64-musl"
RL_REPO_RAW="https://raw.githubusercontent.com/GizmoTickler/CellCore"
RL_USIGN_X64_SHA="961aacc9dc143c3e14bd04732e7917ff2801c2b705131ba9416c38e1022bf169"

rl_die() {
  echo "release: ERROR: $*" >&2
  return 1
}

# <upstream>-<package revision>, for example 2.1.2-1.
rl_pkg_version_ok() {
  [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$ ]] ||
    rl_die "version '$1' is not <major>.<minor>.<patch>-<revision> (example: 2.1.2-1)"
}

rl_cargo_version() { # <root>
  awk '/^\[package\]/ { p = 1; next } /^\[/ { p = 0 } p && /^version *=/ { gsub(/[" ]/, "", $0); sub(/^version=/, "", $0); print; exit }' \
    "$1/crates/cellcored/Cargo.toml"
}

rl_npm_version() { # <root>
  sed -n 's/^  "version": "\([^"]*\)",\{0,1\}$/\1/p' "$1/package.json" | head -n 1
}

rl_npm_lock_version() { # <root>
  sed -n 's/^  "version": "\([^"]*\)",\{0,1\}$/\1/p' "$1/package-lock.json" | head -n 1
}

rl_control_version() { # <root>
  sed -n 's/^Version: *//p' "$1/packaging/$RL_PKG/CONTROL/control" | head -n 1
}

rl_lock_version() { # <root>: version of cellcored recorded in Cargo.lock
  awk '/^name = "cellcored"$/ { hit = 1; next } hit && /^version = / { gsub(/"/, "", $3); print $3; exit }' "$1/Cargo.lock"
}

# Every place that states the version agrees with <pkg-version>: Cargo.toml,
# Cargo.lock, package.json, package-lock.json, CONTROL/control, CHANGELOG.md.
rl_check_versions() { # <root> <pkg-version>
  local root="$1" version="$2" upstream cargo npm npm_lock control lock
  rl_pkg_version_ok "$version" || return 1
  upstream="${version%-*}"
  cargo="$(rl_cargo_version "$root")"
  npm="$(rl_npm_version "$root")"
  npm_lock="$(rl_npm_lock_version "$root")"
  control="$(rl_control_version "$root")"
  lock="$(rl_lock_version "$root")"
  [ "$cargo" = "$upstream" ] || { rl_die "crates/cellcored/Cargo.toml is $cargo, releasing $upstream"; return 1; }
  [ "$lock" = "$upstream" ] || { rl_die "Cargo.lock records cellcored $lock, releasing $upstream"; return 1; }
  [ "$npm" = "$upstream" ] || { rl_die "package.json is $npm, releasing $upstream"; return 1; }
  [ "$npm_lock" = "$upstream" ] || { rl_die "package-lock.json is $npm_lock, releasing $upstream"; return 1; }
  [ "$control" = "$version" ] || { rl_die "CONTROL/control is $control, releasing $version"; return 1; }
  grep -q "^## ${upstream//./\\.}\( \|$\)" "$root/CHANGELOG.md" ||
    { rl_die "CHANGELOG.md has no '## $upstream' section"; return 1; }
}

# Version a cellcored binary was built from (the CELLCORE_PKG_VERSION marker
# in cli.rs). The aarch64 binary cannot be run on the build host.
rl_binary_version() { # <binary>
  local found
  found="$(LC_ALL=C grep -a -o 'CELLCORE_PKG_VERSION=[0-9A-Za-z.+~-]*;' "$1" | sort -u)" || true
  [ -n "$found" ] || { rl_die "$1 carries no CELLCORE_PKG_VERSION marker (not a cellcored build?)"; return 1; }
  [ "$(printf '%s\n' "$found" | wc -l)" -eq 1 ] || { rl_die "$1 carries more than one version marker"; return 1; }
  found="${found#CELLCORE_PKG_VERSION=}"
  printf '%s\n' "${found%;}"
}

rl_check_binary() { # <binary> <pkg-version>
  local got
  [ -s "$1" ] || { rl_die "no binary at $1"; return 1; }
  got="$(rl_binary_version "$1")" || return 1
  [ "$got" = "${2%-*}" ] || { rl_die "$1 was built from version $got, releasing ${2%-*}"; return 1; }
}

# A binary reused with --skip-rust must be newer than every build input.
rl_binary_is_fresh() { # <binary> <root>
  local newer
  [ -s "$1" ] || { rl_die "no binary at $1"; return 1; }
  newer="$(find "$2/crates" "$2/Cargo.toml" "$2/Cargo.lock" "$2/rust-toolchain.toml" "$2/.cargo" \
    -type f -newer "$1" -print 2>/dev/null | head -n 1)"
  [ -z "$newer" ] || { rl_die "$1 is older than $newer; rebuild instead of --skip-rust"; return 1; }
}

rl_tree_clean() { # <root>
  local dirty
  dirty="$(git -C "$1" status --porcelain)"
  [ -z "$dirty" ] || { rl_die "the working tree has uncommitted changes:"$'\n'"$dirty"; return 1; }
}

# Channels. Production is feed/ on main, the URL every installed device
# already uses. Staging is the same path on the staging branch; only the QA
# modem's customfeeds.conf points there.
rl_channel_branch() { # <channel>
  case "$1" in
    staging) echo "staging" ;;
    production) echo "main" ;;
    *) rl_die "unknown channel '$1' (staging or production)" ;;
  esac
}

rl_feed_url() { # <channel>
  local branch
  branch="$(rl_channel_branch "$1")" || return 1
  case "$1" in
    staging) echo "${CELLCORE_STAGING_FEED_URL:-$RL_REPO_RAW/$branch/feed}" ;;
    production) echo "${CELLCORE_PRODUCTION_FEED_URL:-$RL_REPO_RAW/$branch/feed}" ;;
  esac
}

rl_index_versions() { # <Packages file>: every version of sdxpinn-cellcore in an index, newest first
  awk -v pkg="$RL_PKG" '/^Package:/ { cur = $2 } /^Version:/ && cur == pkg { print $2 }' "$1" | sort -rV
}

rl_index_version() { # <Packages file>: newest version of sdxpinn-cellcore in an index
  rl_index_versions "$1" | head -n 1
}

rl_index_sha256() { # <Packages file> <ipk file name>: SHA-256 the index records for it
  awk -v f="$2" '
    function flush() { if (file == f && sha != "") { print sha; found = 1 } file = sha = "" }
    /^Filename:/  { file = $2 }
    /^SHA256sum:/ { sha = $2 }
    /^$/          { flush() }
    END           { flush() }
  ' "$1" | head -n 1
}

rl_sha256() { sha256sum "$1" | awk '{print $1}'; }

# Overridden in tests.
rl_fetch() { curl -fsSL --proto '=https' --connect-timeout 10 --max-time 60 -H 'Cache-Control: no-cache' -o "$2" "$1"; }
rl_now() { date +%s; }
rl_sleep() { sleep "$1"; }

# Poll until <url>/Packages and Packages.sig are byte-identical to the local
# signed index. raw.githubusercontent.com caches for minutes, so this waits
# on a wall-clock deadline instead of sleeping a fixed time.
rl_wait_published() { # <feed-url> <local feed dir> [timeout secs] [interval secs]
  local url="$1" dir="$2" timeout="${3:-900}" interval="${4:-15}" tmp deadline want_p want_s
  want_p="$(rl_sha256 "$dir/Packages")"
  want_s="$(rl_sha256 "$dir/Packages.sig")"
  tmp="$(mktemp -d)"
  deadline=$(($(rl_now) + timeout))
  while :; do
    if rl_fetch "$url/Packages" "$tmp/Packages" 2>/dev/null && rl_fetch "$url/Packages.sig" "$tmp/Packages.sig" 2>/dev/null &&
      [ "$(rl_sha256 "$tmp/Packages")" = "$want_p" ] && [ "$(rl_sha256 "$tmp/Packages.sig")" = "$want_s" ]; then
      rm -rf "$tmp"
      return 0
    fi
    if [ "$(rl_now)" -ge "$deadline" ]; then
      rm -rf "$tmp"
      rl_die "$url does not serve this release's signed index after ${timeout}s (was the branch pushed?)"
      return 1
    fi
    rl_sleep "$interval"
  done
}

# The SHA-256 feed/PROVENANCE.md pins for scripts/feed/usign_x64 (the
# "SHA-256" row of its "Signing Tool" section). Empty when absent.
rl_provenance_usign_sha() { # <root>
  awk '
    /^## / { insec = ($0 ~ /scripts\/feed\/usign_x64/) }
    insec && /^\| *SHA-256 *\|/ { gsub(/[`| ]/, "", $0); sub(/^SHA-256/, "", $0); print; exit }
  ' "$1/feed/PROVENANCE.md" 2>/dev/null
}

# A usign to sign and verify with, failing closed. The system one when it is
# installed (preferred: a build the release engineer can account for).
# Otherwise, on x86-64 Linux only, the checked-in scripts/feed/usign_x64 is
# used if and only if its SHA-256 equals both the value pinned in
# feed/PROVENANCE.md and RL_USIGN_X64_SHA; any mismatch, a missing or
# malformed pin, or another platform is refused. release.sh hands this tool
# the private feed key, so a tampered binary must never be run.
rl_resolve_usign() { # <root>
  local sys pinned got
  sys="$(command -v usign 2>/dev/null || true)"
  if [ -n "$sys" ] && [ "$(readlink -f "$sys")" != "$(readlink -f "$1/scripts/feed/usign_x64")" ]; then
    echo "$sys"
    return 0
  fi
  local bundled="$1/scripts/feed/usign_x64"
  if [ "${RL_UNAME_S:-$(uname -s)}" != "Linux" ] || [ "${RL_UNAME_M:-$(uname -m)}" != "x86_64" ] || [ ! -x "$bundled" ]; then
    rl_die "usign not found: install it (see feed/PROVENANCE.md)"
    return 1
  fi
  pinned="$(rl_provenance_usign_sha "$1")"
  [[ "$pinned" =~ ^[0-9a-f]{64}$ ]] ||
    { rl_die "feed/PROVENANCE.md pins no SHA-256 for scripts/feed/usign_x64; refusing to run it (install usign)"; return 1; }
  [ "$pinned" = "$RL_USIGN_X64_SHA" ] ||
    { rl_die "feed/PROVENANCE.md and release-lib.sh pin different hashes for scripts/feed/usign_x64; refusing to run it"; return 1; }
  got="$(rl_sha256 "$bundled")"
  [ "$got" = "$pinned" ] ||
    { rl_die "scripts/feed/usign_x64 (sha256 $got) does not match the hash pinned in feed/PROVENANCE.md; refusing to run it"; return 1; }
  echo "$bundled"
}

# Lay out the package tree (CONTROL/ + root/) in <out> from the repository,
# a cross-compiled daemon and a built frontend. Nothing tracked is modified.
rl_stage_package() { # <root> <binary> <dist dir> <out pkg dir>
  local root="$1" bin="$2" dist="$3" out="$4"
  [ -s "$bin" ] || { rl_die "no binary at $bin"; return 1; }
  [ -s "$dist/index.html" ] || { rl_die "no frontend build at $dist (index.html missing)"; return 1; }
  rm -rf "$out"
  mkdir -p "$out/root/www" "$out/root/etc/init.d" "$out/root/usr/sbin" "$out/root/usr/bin"
  cp -a "$root/packaging/$RL_PKG/CONTROL" "$out/CONTROL"
  cp -a "$dist/." "$out/root/www/"
  mv -f "$out/root/www/index.html" "$out/root/www/login.html"
  # Ship standalone .br-only assets in /www: omit redundant raw originals and .gz
  # duplicates whenever a .br sibling exists (login.html and < 256 B files stay raw).
  local br base lower
  while IFS= read -r -d '' br; do
    base="${br%.br}"
    lower="${base,,}"
    case "$lower" in
      *.js|*.css|*.svg|*.json|*.webmanifest)
        rm -f "$base" "${base}.gz"
        ;;
    esac
  done < <(find "$out/root/www" -type f -name '*.br' -print0)
  install -m 0755 "$bin" "$out/root/usr/sbin/cellcored"
  install -m 0755 "$root/scripts/etc/init.d/cellcored" "$out/root/etc/init.d/cellcored"
  install -m 0755 "$root/scripts/etc/init.d/dropbear-lan-watchdog" "$out/root/etc/init.d/dropbear-lan-watchdog"
  ln -s cellcored "$out/root/usr/sbin/r10-modem-ctl"
  ln -s cellcored "$out/root/usr/sbin/modem-ctl"
  ln -s ../sbin/cellcored "$out/root/usr/bin/cellctl"
  ln -s ../sbin/cellcored "$out/root/usr/bin/quecctl"
  ln -s ../sbin/cellcored "$out/root/usr/bin/menu"
}

rl_bundle_name() { # <pkg-version>
  printf 'cellcore-%s-%s.tar.gz\n' "$1" "$RL_BUNDLE_ARCH"
}

# Verify the embedded manifest.json.sig inside a universal .tar.gz bundle.
rl_verify_bundle_sig() { # <bundle.tar.gz> <usign-bin> <usign.pub>
  local bundle="$1" usign="$2" pub="$3" tmp
  [ -s "$bundle" ] || { rl_die "missing bundle: $bundle"; return 1; }
  tmp="$(mktemp -d)"
  if ! tar -xzf "$bundle" -C "$tmp" manifest.json manifest.json.sig 2>/dev/null; then
    rm -rf "$tmp"
    rl_die "$bundle does not contain manifest.json and manifest.json.sig"
    return 1
  fi
  if ! "$usign" -V -m "$tmp/manifest.json" -x "$tmp/manifest.json.sig" -p "$pub" >/dev/null 2>&1; then
    rm -rf "$tmp"
    rl_die "$bundle manifest.json.sig does not verify against $pub"
    return 1
  fi
  rm -rf "$tmp"
}
