#!/usr/bin/env bash
# Offline tests for scripts/lib/release-lib.sh, the checks scripts/release.sh
# is built from. release.sh itself is never executed here: it signs with the
# feed key and talks to modems. Only its syntax and its use of the library
# are checked.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/release-lib.sh
. "$ROOT/scripts/lib/release-lib.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; }
passes() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
refuses() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }

# A minimal repository skeleton at <dir> stating <upstream> / <pkg-version>.
skeleton() { # <dir> <cargo> <lock> <npm> <control> <changelog heading> [npm lock]
  mkdir -p "$1/crates/cellcored/src" "$1/packaging/sdxpinn-cellcore/CONTROL" "$1/.cargo"
  printf '[package]\nname = "cellcored"\nversion = "%s"\n\n[dependencies]\nfoo = { version = "9.9.9" }\n' "$2" > "$1/crates/cellcored/Cargo.toml"
  printf '[[package]]\nname = "aaa"\nversion = "0.0.1"\n\n[[package]]\nname = "cellcored"\nversion = "%s"\n' "$3" > "$1/Cargo.lock"
  printf '{\n  "name": "cellcore",\n  "version": "%s",\n  "dependencies": { "x": { "version": "7.7.7" } }\n}\n' "$4" > "$1/package.json"
  printf '{\n  "name": "cellcore",\n  "version": "%s",\n  "packages": { "": { "version": "0.0.0" } }\n}\n' "${7:-$4}" > "$1/package-lock.json"
  printf 'Package: sdxpinn-cellcore\nVersion: %s\nArchitecture: sdxpinn\n' "$5" > "$1/packaging/sdxpinn-cellcore/CONTROL/control"
  printf '# Changelog\n\n## %s\n\n- change\n' "$6" > "$1/CHANGELOG.md"
  printf '[workspace]\n' > "$1/Cargo.toml"
  printf '[toolchain]\n' > "$1/rust-toolchain.toml"
  printf '# cfg\n' > "$1/.cargo/config.toml"
}

echo "version consistency"
skeleton "$WORK/good" 2.1.2 2.1.2 2.1.2 2.1.2-1 "2.1.2 — Title"
passes "all six places agree" rl_check_versions "$WORK/good" 2.1.2-1
refuses "version without a package revision" rl_check_versions "$WORK/good" 2.1.2
refuses "version with shell characters" rl_check_versions "$WORK/good" '2.1.2-1;id'
refuses "releasing a different version than the tree states" rl_check_versions "$WORK/good" 2.1.3-1
skeleton "$WORK/cargo" 2.1.1 2.1.2 2.1.2 2.1.2-1 "2.1.2"
refuses "Cargo.toml behind" rl_check_versions "$WORK/cargo" 2.1.2-1
skeleton "$WORK/lock" 2.1.2 2.1.1 2.1.2 2.1.2-1 "2.1.2"
refuses "Cargo.lock behind" rl_check_versions "$WORK/lock" 2.1.2-1
skeleton "$WORK/npm" 2.1.2 2.1.2 2.1.1 2.1.2-1 "2.1.2"
refuses "package.json behind" rl_check_versions "$WORK/npm" 2.1.2-1
skeleton "$WORK/npmlock" 2.1.2 2.1.2 2.1.2 2.1.2-1 "2.1.2" 2.1.1
refuses "package-lock.json behind" rl_check_versions "$WORK/npmlock" 2.1.2-1
skeleton "$WORK/control" 2.1.2 2.1.2 2.1.2 2.1.2-2 "2.1.2"
refuses "CONTROL/control on another package revision" rl_check_versions "$WORK/control" 2.1.2-1
skeleton "$WORK/changelog" 2.1.2 2.1.2 2.1.2 2.1.2-1 "2.1.20 — not this one"
refuses "CHANGELOG without a section for the version" rl_check_versions "$WORK/changelog" 2.1.2-1
passes "the real tree is consistent" rl_check_versions "$ROOT" "$(rl_control_version "$ROOT")"

echo "binary version marker"
printf 'junk\0CELLCORE_PKG_VERSION=2.1.2;2.9.9 other strings\0' > "$WORK/bin-ok"
printf 'junk\0no marker here\0' > "$WORK/bin-none"
printf 'CELLCORE_PKG_VERSION=2.1.2;\0CELLCORE_PKG_VERSION=2.1.1;' > "$WORK/bin-two"
: > "$WORK/bin-empty"
if [ "$(rl_binary_version "$WORK/bin-ok" 2>/dev/null)" = "2.1.2" ]; then ok "reads the marker, stops at its delimiter"; else bad "reads the marker, stops at its delimiter"; fi
passes "binary built from the released version" rl_check_binary "$WORK/bin-ok" 2.1.2-1
passes "a package revision bump reuses the same daemon version" rl_check_binary "$WORK/bin-ok" 2.1.2-3
refuses "binary from the previous version" rl_check_binary "$WORK/bin-ok" 2.1.3-1
refuses "file without a marker" rl_check_binary "$WORK/bin-none" 2.1.2-1
refuses "file with two markers" rl_check_binary "$WORK/bin-two" 2.1.2-1
refuses "empty file" rl_check_binary "$WORK/bin-empty" 2.1.2-1
refuses "missing file" rl_check_binary "$WORK/bin-absent" 2.1.2-1

echo "--skip-rust freshness"
touch -d '2026-01-01 00:00:00' "$WORK/good/crates/cellcored/Cargo.toml" "$WORK/good/Cargo.lock" \
  "$WORK/good/Cargo.toml" "$WORK/good/rust-toolchain.toml" "$WORK/good/.cargo/config.toml"
printf 'x' > "$WORK/good/crates/cellcored/src/main.rs"
touch -d '2026-01-01 00:00:00' "$WORK/good/crates/cellcored/src/main.rs"
cp "$WORK/bin-ok" "$WORK/bin-fresh"
touch -d '2026-01-02 00:00:00' "$WORK/bin-fresh"
passes "binary newer than every input" rl_binary_is_fresh "$WORK/bin-fresh" "$WORK/good"
touch -d '2026-01-03 00:00:00' "$WORK/good/crates/cellcored/src/main.rs"
refuses "a source file changed after the build" rl_binary_is_fresh "$WORK/bin-fresh" "$WORK/good"
touch -d '2026-01-01 00:00:00' "$WORK/good/crates/cellcored/src/main.rs"
touch -d '2026-01-03 00:00:00' "$WORK/good/Cargo.lock"
refuses "Cargo.lock changed after the build" rl_binary_is_fresh "$WORK/bin-fresh" "$WORK/good"

echo "clean tree"
git -C "$WORK/good" init -q
git -C "$WORK/good" -c user.name=t -c user.email=t@example.invalid add -A
git -C "$WORK/good" -c user.name=t -c user.email=t@example.invalid commit -q -m init
passes "committed tree is clean" rl_tree_clean "$WORK/good"
echo change >> "$WORK/good/CHANGELOG.md"
refuses "modified file" rl_tree_clean "$WORK/good"
git -C "$WORK/good" checkout -q -- CHANGELOG.md
: > "$WORK/good/untracked"
refuses "untracked file" rl_tree_clean "$WORK/good"
rm "$WORK/good/untracked"

echo "channels"
staging_url="$(rl_feed_url staging)"
production_url="$(rl_feed_url production)"
if [ "$staging_url" != "$production_url" ]; then ok "staging and production are different feed URLs"; else bad "staging and production are different feed URLs"; fi
if [ "$production_url" = "https://raw.githubusercontent.com/GizmoTickler/CellCore/main/feed" ]; then ok "production stays on the URL installed devices use"; else bad "production stays on the URL installed devices use"; fi
if grep -qF "DEFAULT_FEED_URL=\"$production_url\"" "$ROOT/install.sh"; then ok "install.sh defaults to the production channel"; else bad "install.sh defaults to the production channel"; fi
if [ "$(rl_channel_branch staging)" = "staging" ] && [ "$(rl_channel_branch production)" = "main" ]; then ok "channel branches"; else bad "channel branches"; fi
refuses "unknown channel" rl_feed_url nightly

echo "index readers"
if [ "$(rl_index_version "$ROOT/feed/Packages")" = "$(sed -n '/^Package: sdxpinn-cellcore$/,/^$/s/^Version: //p' "$ROOT/feed/Packages" | sort -V | tail -n 1)" ]; then ok "version of sdxpinn-cellcore in the real index"; else bad "version of sdxpinn-cellcore in the real index"; fi
real_ipk="$(sed -n '/^Package: sdxpinn-cellcore$/,/^$/s/^Filename: //p' "$ROOT/feed/Packages" | head -n 1)"
printf 'Package: sdxpinn-cellcore\nVersion: 2.1.1-1\nFilename: a.ipk\n\nPackage: other\nVersion: 9.9.9\n\nPackage: sdxpinn-cellcore\nVersion: 3.0.0-1\nFilename: b.ipk\n' > "$WORK/two.Packages"
if [ "$(rl_index_version "$WORK/two.Packages")" = "3.0.0-1" ] && [ "$(rl_index_versions "$WORK/two.Packages" | tr '\n' ' ')" = "3.0.0-1 2.1.1-1 " ]; then
  ok "an index with the current and the previous release: newest first, in any stanza order"
else
  bad "an index with the current and the previous release: newest first, in any stanza order"
fi
if [ "$(rl_index_sha256 "$ROOT/feed/Packages" "$real_ipk")" = "$(rl_sha256 "$ROOT/feed/$real_ipk")" ]; then ok "the real index records the hash of the committed ipk"; else bad "the real index records the hash of the committed ipk"; fi
if [ -z "$(rl_index_sha256 "$ROOT/feed/Packages" "nope.ipk")" ]; then ok "no hash for a file the index does not list"; else bad "no hash for a file the index does not list"; fi

echo "signing tool"
mkdir -p "$WORK/u/scripts/feed" "$WORK/u/feed" "$WORK/nousign"
cp "$ROOT/feed/PROVENANCE.md" "$WORK/u/feed/"
cp "$ROOT/scripts/feed/usign_x64" "$WORK/u/scripts/feed/usign_x64"
if [ "$(rl_provenance_usign_sha "$ROOT")" = "$RL_USIGN_X64_SHA" ]; then ok "PROVENANCE.md pins the hash release-lib.sh records"; else bad "PROVENANCE.md pins the hash release-lib.sh records"; fi
# No system usign on PATH for these (a PATH with only the coreutils it needs).
nopath="$WORK/nousign"
for t in awk sha256sum readlink uname sed head; do ln -sf "$(command -v "$t")" "$nopath/$t"; done
if got="$(PATH="$nopath" RL_UNAME_S=Linux RL_UNAME_M=x86_64 rl_resolve_usign "$WORK/u" 2>/dev/null)" && [ "$got" = "$WORK/u/scripts/feed/usign_x64" ]; then
  ok "the checked-in usign is used when its hash matches PROVENANCE.md"
else
  bad "the checked-in usign is used when its hash matches PROVENANCE.md"
fi
printf 'x' >> "$WORK/u/scripts/feed/usign_x64"
refuses "a modified checked-in usign is refused" env PATH="$nopath" RL_UNAME_S=Linux RL_UNAME_M=x86_64 bash -c ". '$ROOT/scripts/lib/release-lib.sh'; rl_resolve_usign '$WORK/u'"
cp "$ROOT/scripts/feed/usign_x64" "$WORK/u/scripts/feed/usign_x64"
sed -i 's/^| SHA-256 | `961a/| SHA-256 | `0000/' "$WORK/u/feed/PROVENANCE.md"
refuses "a pin in PROVENANCE.md that differs is refused" env PATH="$nopath" RL_UNAME_S=Linux RL_UNAME_M=x86_64 bash -c ". '$ROOT/scripts/lib/release-lib.sh'; rl_resolve_usign '$WORK/u'"
rm "$WORK/u/feed/PROVENANCE.md"
refuses "no PROVENANCE.md pin, no checked-in usign" env PATH="$nopath" RL_UNAME_S=Linux RL_UNAME_M=x86_64 bash -c ". '$ROOT/scripts/lib/release-lib.sh'; rl_resolve_usign '$WORK/u'"
cp "$ROOT/feed/PROVENANCE.md" "$WORK/u/feed/"
refuses "not on another platform" env PATH="$nopath" RL_UNAME_S=Darwin RL_UNAME_M=arm64 bash -c ". '$ROOT/scripts/lib/release-lib.sh'; rl_resolve_usign '$WORK/u'"
mkdir -p "$WORK/sysbin"
printf '#!/bin/sh\nexit 0\n' > "$WORK/sysbin/usign"; chmod +x "$WORK/sysbin/usign"
if [ "$(PATH="$WORK/sysbin:$nopath" rl_resolve_usign "$WORK/u" 2>/dev/null)" = "$WORK/sysbin/usign" ]; then ok "a system usign is preferred"; else bad "a system usign is preferred"; fi

echo "publish wait"
mkdir -p "$WORK/local" "$WORK/remote"
printf 'new index\n' > "$WORK/local/Packages"
printf 'new sig\n' > "$WORK/local/Packages.sig"
printf 'old index\n' > "$WORK/remote/Packages"
printf 'old sig\n' > "$WORK/remote/Packages.sig"
CLOCK=0
POLLS=0
rl_now() { echo "$CLOCK"; }
rl_fetch() { cp "$WORK/remote/${1##*/}" "$2"; }
# Each sleep advances the fake clock; the new index appears at t >= 45.
rl_sleep() {
  CLOCK=$((CLOCK + $1))
  POLLS=$((POLLS + 1))
  if [ "$CLOCK" -ge 45 ]; then cp "$WORK/local/Packages" "$WORK/local/Packages.sig" "$WORK/remote/"; fi
}
if rl_wait_published "https://feed.test/feed" "$WORK/local" 900 15 >/dev/null 2>&1 && [ "$POLLS" -eq 3 ]; then
  ok "polls until the URL serves the signed index (3 polls)"
else
  bad "polls until the URL serves the signed index (got $POLLS polls)"
fi
# Never published: gives up at the deadline instead of looping.
printf 'old index\n' > "$WORK/remote/Packages"
CLOCK=0
rl_sleep() { CLOCK=$((CLOCK + $1)); }
refuses "an unpublished feed fails at the deadline" rl_wait_published "https://feed.test/feed" "$WORK/local" 60 15
if [ "$CLOCK" -ge 60 ] && [ "$CLOCK" -le 75 ]; then ok "the deadline is wall-clock"; else bad "the deadline is wall-clock (clock=$CLOCK)"; fi
# Index right, signature still the old one: not published.
cp "$WORK/local/Packages" "$WORK/remote/Packages"
printf 'old sig\n' > "$WORK/remote/Packages.sig"
CLOCK=0
refuses "index without its matching signature is not published" rl_wait_published "https://feed.test/feed" "$WORK/local" 30 15
rl_fetch() { return 22; }
CLOCK=0
refuses "a feed that cannot be fetched fails at the deadline" rl_wait_published "https://feed.test/feed" "$WORK/local" 30 15

echo "package staging"
mkdir -p "$WORK/dist/assets"
printf '<html></html>' > "$WORK/dist/index.html"
printf 'const app = "%0400d";\n' 0 > "$WORK/dist/assets/app.js"
printf 'body { color: #fff; %0400d }\n' 0 > "$WORK/dist/assets/style.css"
printf 'tiny' > "$WORK/dist/assets/tiny.js"
printf '{"name":"CellCore","pad":"%0400d"}\n' 0 > "$WORK/dist/manifest.webmanifest"
# Run precompress-dist.mjs against $WORK/dist and verify .br-only emission (no .gz).
if (cd "$WORK" && node "$ROOT/scripts/precompress-dist.mjs") >/dev/null 2>&1; then
  ok "precompress-dist.mjs runs on dist/"
else
  bad "precompress-dist.mjs runs on dist/"
fi
passes "precompress-dist.mjs emits .br for >= 256 B js" test -f "$WORK/dist/assets/app.js.br"
passes "precompress-dist.mjs emits .br for >= 256 B css" test -f "$WORK/dist/assets/style.css.br"
passes "precompress-dist.mjs emits .br for >= 256 B webmanifest" test -f "$WORK/dist/manifest.webmanifest.br"
refuses "precompress-dist.mjs skips < 256 B assets" test -e "$WORK/dist/assets/tiny.js.br"
refuses "precompress-dist.mjs does not emit .gz duplicates" test -e "$WORK/dist/assets/app.js.gz"
# Seed a stray .gz sibling to confirm rl_stage_package strips both raw and .gz when .br exists.
printf 'gz' > "$WORK/dist/assets/app.js.gz"
if rl_stage_package "$ROOT" "$WORK/bin-ok" "$WORK/dist" "$WORK/pkg" >/dev/null 2>&1; then ok "stages a package tree"; else bad "stages a package tree"; fi
passes "SPA entry is served as login.html" test -f "$WORK/pkg/root/www/login.html"
refuses "index.html is not shipped" test -e "$WORK/pkg/root/www/index.html"
passes "staged /www ships app.js.br" test -f "$WORK/pkg/root/www/assets/app.js.br"
refuses "staged /www omits raw app.js when .br exists" test -e "$WORK/pkg/root/www/assets/app.js"
refuses "staged /www omits .gz duplicate when .br exists" test -e "$WORK/pkg/root/www/assets/app.js.gz"
passes "staged /www ships style.css.br" test -f "$WORK/pkg/root/www/assets/style.css.br"
refuses "staged /www omits raw style.css when .br exists" test -e "$WORK/pkg/root/www/assets/style.css"
passes "staged /www ships manifest.webmanifest.br" test -f "$WORK/pkg/root/www/manifest.webmanifest.br"
refuses "staged /www omits raw manifest.webmanifest when .br exists" test -e "$WORK/pkg/root/www/manifest.webmanifest"
passes "staged /www keeps < 256 B tiny.js uncompressed" test -f "$WORK/pkg/root/www/assets/tiny.js"
passes "source dist/ keeps raw app.js for local preview" test -f "$WORK/dist/assets/app.js"
passes "daemon is executable" test -x "$WORK/pkg/root/usr/sbin/cellcored"
for link in usr/bin/cellctl usr/bin/quecctl usr/bin/menu usr/sbin/modem-ctl usr/sbin/r10-modem-ctl; do
  if [ -L "$WORK/pkg/root/$link" ] && [ "$(readlink -f "$WORK/pkg/root/$link")" = "$(readlink -f "$WORK/pkg/root/usr/sbin/cellcored")" ]; then
    ok "$link points at the daemon"
  else
    bad "$link points at the daemon"
  fi
done
for f in etc/init.d/cellcored etc/init.d/dropbear-lan-watchdog; do passes "$f is executable" test -x "$WORK/pkg/root/$f"; done
passes "CONTROL is copied, not edited in the checkout" cmp -s "$ROOT/packaging/sdxpinn-cellcore/CONTROL/control" "$WORK/pkg/CONTROL/control"
if SOURCE_DATE_EPOCH=1700000000 python3 "$ROOT/scripts/feed/build_ipk.py" "$WORK/pkg" --out "$WORK/out" >/dev/null 2>&1 &&
  [ -s "$WORK/out/sdxpinn-cellcore_$(rl_control_version "$ROOT")_sdxpinn.ipk" ]; then
  ok "the staged tree builds into an ipk named after CONTROL/control"
else
  bad "the staged tree builds into an ipk named after CONTROL/control"
fi
if [ "$(rl_bundle_name "4.2.0-1")" = "cellcore-4.2.0-1-aarch64-musl.tar.gz" ]; then
  ok "rl_bundle_name formats universal bundle filename"
else
  bad "rl_bundle_name formats universal bundle filename"
fi
if "$ROOT/scripts/feed/usign_x64" -G -s "$WORK/test.sec" -p "$WORK/test.pub" >/dev/null 2>&1 &&
  SOURCE_DATE_EPOCH=1700000000 python3 "$ROOT/scripts/feed/build_bundle.py" "$WORK/pkg" --out "$WORK/out" \
    --init-dir "$ROOT/packaging/init" --usign "$ROOT/scripts/feed/usign_x64" --usign-key "$WORK/test.sec" >/dev/null 2>&1 &&
  rl_verify_bundle_sig "$WORK/out/$(rl_bundle_name "$(rl_control_version "$ROOT")")" "$ROOT/scripts/feed/usign_x64" "$WORK/test.pub" >/dev/null 2>&1; then
  ok "the staged tree builds into a signed universal bundle verified by rl_verify_bundle_sig"
else
  bad "the staged tree builds into a signed universal bundle verified by rl_verify_bundle_sig"
fi
# Verify N-1 universal bundle retention across 3 sequential releases (N and N-1 kept, N-2 pruned).
mkdir -p "$WORK/bfeed"
: > "$WORK/bfeed/Packages"
for v in 4.1.0-1 4.1.1-1 4.2.0-1; do
  cp -a "$WORK/pkg" "$WORK/pkg-$v"
  sed -i "s/^Version:.*/Version: $v/" "$WORK/pkg-$v/CONTROL/control"
  SOURCE_DATE_EPOCH=1700000000 python3 "$ROOT/scripts/feed/build_ipk.py" "$WORK/pkg-$v" --out "$WORK/out-$v" >/dev/null 2>&1
  SOURCE_DATE_EPOCH=1700000000 python3 "$ROOT/scripts/feed/build_bundle.py" "$WORK/pkg-$v" --out "$WORK/out-$v" --init-dir "$ROOT/packaging/init" >/dev/null 2>&1
  python3 "$ROOT/scripts/feed/build_feed.py" --prune-missing --keep-previous sdxpinn-cellcore \
    --bundle "$WORK/out-$v/$(rl_bundle_name "$v")" \
    "$WORK/bfeed" "$WORK/out-$v/sdxpinn-cellcore_${v}_sdxpinn.ipk" >/dev/null 2>&1
done
if [ -f "$WORK/bfeed/$(rl_bundle_name 4.2.0-1)" ] &&
   [ -f "$WORK/bfeed/$(rl_bundle_name 4.1.1-1)" ] &&
   [ ! -e "$WORK/bfeed/$(rl_bundle_name 4.1.0-1)" ]; then
  ok "publishing N retains N and N-1 universal bundles and prunes N-2"
else
  bad "publishing N retains N and N-1 universal bundles and prunes N-2"
fi
refuses "refuses to stage without a frontend build" rl_stage_package "$ROOT" "$WORK/bin-ok" "$WORK/nodist" "$WORK/pkg2"
refuses "refuses to stage without a binary" rl_stage_package "$ROOT" "$WORK/bin-absent" "$WORK/dist" "$WORK/pkg3"

echo "release.sh (static checks only, never executed)"
REL="$ROOT/scripts/release.sh"
passes "syntax" bash -n "$REL"
refuses "does not accept unknown host keys" grep -q 'accept-new' "$REL"
passes "requires known host keys" grep -q 'StrictHostKeyChecking=yes' "$REL"
passes "cargo runs with --locked" bash -c "! grep -E '^ *cargo (test|clippy|build)' '$REL' | grep -v -- '--locked'"
passes "installs frontend deps from the lockfile" grep -q '^  npm ci$' "$REL"
passes "runs the frontend tests" grep -q '^  npm test$' "$REL"
passes "keeps the previous release in the signed index" grep -q -- '--keep-previous "\$RL_PKG"' "$REL"
passes "stages universal bundle alongside --keep-previous in primary build_feed call" grep -q -- '--keep-previous "\$RL_PKG" --bundle "\$bundle"' "$REL"
passes "builds and signs universal bundle alongside ipk" bash -c "grep -q 'build_bundle.py' '$REL' && grep -q 'rl_verify_bundle_sig' '$REL'"
passes "audits dependencies" bash -c "grep -q 'cargo deny' '$REL' && grep -q 'npm audit' '$REL'"
refuses "never rewrites CONTROL/control" grep -q 'sed -i' "$REL"
# Signing happens on the scratch copy, and the checkout's feed/ is replaced
# only after the verification that follows it.
sign_line="$(grep -n -- '-S -m "\$work/feed/Packages"' "$REL" | head -n 1 | cut -d: -f1)"
verify_line="$(grep -n -- '-V -m "\$work/feed/Packages"' "$REL" | head -n 1 | cut -d: -f1)"
swap_line="$(grep -n 'mv "\$ROOT/feed.new" "\$ROOT/feed"' "$REL" | head -n 1 | cut -d: -f1)"
if [ -n "$sign_line" ] && [ -n "$verify_line" ] && [ -n "$swap_line" ] && [ "$sign_line" -lt "$verify_line" ] && [ "$verify_line" -lt "$swap_line" ]; then
  ok "feed/ is replaced only after the scratch copy is signed and verified"
else
  bad "feed/ is replaced only after the scratch copy is signed and verified"
fi
# Within publish and deploy, the wait for the published index precedes any upgrade.
pub_wait="$(awk '/^cmd_deploy\(\)/ { f = 1 } f && /rl_wait_published/ { print NR; exit }' "$REL")"
upgrade="$(awk '/^cmd_deploy\(\)/ { f = 1 } f && /cellctl upgrade --yes/ { print NR; exit }' "$REL")"
if [ -n "$pub_wait" ] && [ -n "$upgrade" ] && [ "$pub_wait" -lt "$upgrade" ]; then ok "deploy checks the channel serves the release before upgrading"; else bad "deploy checks the channel serves the release before upgrading"; fi
prod_gate="$(awk '/^cmd_publish\(\)/ { f = 1 } f && /staging_runs/ { print NR; exit }' "$REL")"
prod_push="$(awk '/^cmd_publish\(\)/ { f = 1 } f && /git push origin "HEAD:refs/ { print NR; exit }' "$REL")"
if [ -n "$prod_gate" ] && [ -n "$prod_push" ] && [ "$prod_gate" -lt "$prod_push" ]; then ok "production is published only after the QA modem runs the release"; else bad "production is published only after the QA modem runs the release"; fi

echo
echo "release tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
