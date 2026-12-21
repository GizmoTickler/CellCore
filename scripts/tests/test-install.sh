#!/usr/bin/env bash
# Offline tests for install.sh. Every external tool is a fake on PATH and the
# file system is a scratch directory (CELLCORE_INSTALL_ROOT), so nothing here
# can reach a modem, the network or this machine's /etc.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL="$ROOT/install.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; }
check() { # check <description> <command...>
  local d="$1"; shift
  if "$@"; then ok "$d"; else bad "$d"; fi
}

IPK_BYTES="this is the package payload"
IPK_SHA="$(printf '%s' "$IPK_BYTES" | sha256sum | awk '{print $1}')"

# new_case <name>: fresh root, fake tools, a feed with 2.1.0-1 and 2.1.1-1.
new_case() {
  C="$WORK/$1"
  mkdir -p "$C/root/etc/opkg/keys" "$C/bin" "$C/feed"
  : > "$C/log"
  printf 'dest root /\noption check_signature 0\n' > "$C/root/etc/opkg.conf"
  printf 'WRONG KEY\n' > "$C/root/etc/opkg/keys/14647e6bee9674ba"
  printf 'src/gz other https://example.invalid/other\nsrc/gz CellCore-repo https://old.invalid/feed\n' \
    > "$C/root/etc/opkg/customfeeds.conf"
  cat > "$C/feed/Packages" <<PKG
Package: sdxpinn-cellcore
Version: 2.1.0-1
Filename: sdxpinn-cellcore_2.1.0-1_sdxpinn.ipk
SHA256sum: $(printf '%064d' 0)

Package: tailscale-tiny
Version: 1.0-1
Filename: tailscale-tiny_1.0-1_sdxpinn.ipk
SHA256sum: $(printf '%064d' 1)

Package: sdxpinn-cellcore
Version: 2.1.1-1
Filename: sdxpinn-cellcore_2.1.1-1_sdxpinn.ipk
SHA256sum: ${IPK_SHA}
PKG
  printf 'signature\n' > "$C/feed/Packages.sig"
  printf '%s' "$IPK_BYTES" > "$C/feed/sdxpinn-cellcore_2.1.1-1_sdxpinn.ipk"

  fake() { printf '#!/bin/sh\n%s\n' "$2" > "$C/bin/$1"; chmod 0755 "$C/bin/$1"; }
  fake id 'echo 0'
  fake sleep 'exit 0'
  fake uci 'echo 192.168.225.1'
  # curl ... -o <file> <url>: serve the last path component from the feed dir.
  fake curl '
out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac; shift; done
echo "curl $url" >> "'"$C"'/log"
[ -f "'"$C"'/feed/${url##*/}" ] || exit 22
cp "'"$C"'/feed/${url##*/}" "$out"'
  # usign -V -m <msg> -x <sig> -p <key>: accept only the embedded key content.
  fake usign '
while [ $# -gt 0 ]; do case "$1" in -p) key="$2"; shift ;; esac; shift; done
echo "usign $key" >> "'"$C"'/log"
[ -f "'"$C"'/usign_reject" ] && exit 1
grep -q "^RWQUZH5r7pZ0ulLC3JfaotxtUoYnUmTrN5IzN8RmZXI1xGURn1z+EKfl$" "$key"'
  fake opkg '
echo "opkg $*" >> "'"$C"'/log"
case "$1" in
  compare-versions) [ "$(printf "%s\n%s\n" "$2" "$4" | sort -V | tail -n1)" = "$2" ] && [ "$2" != "$4" ] ;;
  update) [ ! -f "'"$C"'/update_fails" ] ;;
  install) [ ! -f "'"$C"'/install_fails" ] || exit 1; grep -q "^option check_signature$" "'"$C"'/root/etc/opkg.conf" || exit 9 ;;
esac'
  fake cellctl '
echo "cellctl $*" >> "'"$C"'/log"
[ ! -f "'"$C"'/daemon_down" ]'
}

run_install() { # run_install [VAR=value ...]; output in $C/out, status in RC
  set +e
  env -i PATH="$C/bin:/usr/bin:/bin" CELLCORE_INSTALL_ROOT="$C/root" \
    CELLCORE_FEED_URL="https://feed.test/feed" "$@" sh "$INSTALL" > "$C/out" 2>&1
  RC=$?
  set -e
}

echo "install.sh: verified install"
new_case good
run_install
check "exits 0" [ "$RC" -eq 0 ]
check "replaces a wrong key file with the embedded key" \
  grep -q '^RWQUZH5r7pZ0ulLC3JfaotxtUoYnUmTrN5IzN8RmZXI1xGURn1z+EKfl$' "$C/root/etc/opkg/keys/14647e6bee9674ba"
check "enables opkg signature checking" grep -qx 'option check_signature' "$C/root/etc/opkg.conf"
check "leaves no disabled check_signature line" bash -c "! grep -q 'check_signature 0' '$C/root/etc/opkg.conf'"
check "keeps other opkg.conf lines" grep -qx 'dest root /' "$C/root/etc/opkg.conf"
check "points the feed at the requested URL once" \
  bash -c "[ \"\$(grep -c 'CellCore-repo' '$C/root/etc/opkg/customfeeds.conf')\" = 1 ] && grep -qx 'src/gz CellCore-repo https://feed.test/feed' '$C/root/etc/opkg/customfeeds.conf'"
check "keeps other feeds" grep -q '^src/gz other ' "$C/root/etc/opkg/customfeeds.conf"
check "verifies the index before opkg runs an update" \
  bash -c "[ \"\$(grep -n '^usign' '$C/log' | head -1 | cut -d: -f1)\" -lt \"\$(grep -n '^opkg update' '$C/log' | cut -d: -f1)\" ]"
check "installs the newest version from a local, hash-checked file" \
  grep -Eq '^opkg install /.*/sdxpinn-cellcore_2\.1\.1-1_sdxpinn\.ipk$' "$C/log"
check "never installs by package name" bash -c "! grep -qx 'opkg install sdxpinn-cellcore' '$C/log'"
check "asks the daemon for the installed version" grep -q 'cellctl verify .*--expect-version 2.1.1-1' "$C/log"
check "stages the verified package as the rescue package" \
  bash -c "[ \"\$(cat '$C/root/etc/cellcore-rescue/cellcore.ipk')\" = '$IPK_BYTES' ]"
check "labels the rescue package with its version" \
  bash -c "[ \"\$(cat '$C/root/etc/cellcore-rescue/cellcore.version')\" = '2.1.1-1' ]"
check "leaves no temp file next to the rescue package" \
  bash -c "[ \"\$(ls '$C/root/etc/cellcore-rescue' | wc -l)\" = 2 ]"

echo "install.sh: refusals"
new_case badsig
touch "$C/usign_reject"
run_install
check "bad index signature: non-zero exit" [ "$RC" -ne 0 ]
check "bad index signature: opkg never runs" bash -c "! grep -q '^opkg' '$C/log'"
check "bad index signature: says so" grep -q 'NOT signed by the CellCore key' "$C/out"

new_case nousign
rm "$C/bin/usign"
run_install
check "usign missing: non-zero exit" [ "$RC" -ne 0 ]
check "usign missing: nothing downloaded or installed" bash -c "! grep -Eq '^(opkg|curl)' '$C/log'"
check "usign missing: config untouched" grep -q 'check_signature 0' "$C/root/etc/opkg.conf"

new_case badipk
printf 'swapped payload' > "$C/feed/sdxpinn-cellcore_2.1.1-1_sdxpinn.ipk"
run_install
check "package hash mismatch: non-zero exit" [ "$RC" -ne 0 ]
check "package hash mismatch: opkg install never runs" bash -c "! grep -q '^opkg install' '$C/log'"

# One configured feed is unreachable or unsigned: opkg update exits non-zero.
# The package is pinned by the verified index, so the install goes on.
new_case updatefail
touch "$C/update_fails"
run_install
check "opkg update failure: says so" grep -q 'WARNING: opkg update reported a failure' "$C/out"
check "opkg update failure: still installs only the hash-checked file" \
  bash -c "[ $RC -eq 0 ] && [ \"\$(grep -c '^opkg install' '$C/log')\" = 1 ] && grep -Eq '^opkg install /.*/sdxpinn-cellcore_2\.1\.1-1_sdxpinn\.ipk$' '$C/log'"

# ...and a dependency that is then missing makes opkg install fail the run.
new_case updatefail_dep
touch "$C/update_fails" "$C/install_fails"
run_install
check "opkg update and install failure: non-zero exit" [ "$RC" -ne 0 ]
check "opkg update and install failure: no rescue package staged" [ ! -e "$C/root/etc/cellcore-rescue/cellcore.ipk" ]

new_case unsafe_name
sed -i 's|^Filename: sdxpinn-cellcore_2.1.1-1_sdxpinn.ipk|Filename: ../../etc/passwd|' "$C/feed/Packages"
run_install
check "unsafe file name in index: refused" bash -c "[ $RC -ne 0 ] && ! grep -q '^opkg install' '$C/log'"

new_case daemon_down
touch "$C/daemon_down"
run_install
check "daemon not healthy after install: non-zero exit" [ "$RC" -ne 0 ]
check "daemon not healthy after install: prints recovery steps" grep -q 'opkg remove sdxpinn-cellcore' "$C/out"
check "daemon not healthy after install: no rescue package staged" [ ! -e "$C/root/etc/cellcore-rescue/cellcore.ipk" ]

for url in 'http://feed.test/feed' 'https://feed.test/feed;reboot' 'https://user@feed.test/feed' 'ftp://feed.test/feed' 'https://feed.test/$(id)'; do
  new_case badurl
  run_install CELLCORE_FEED_URL="$url"
  check "feed URL refused: $url" bash -c "[ $RC -ne 0 ] && ! grep -Eq '^(opkg|curl|usign)' '$C/log'"
  rm -rf "$C"
done

new_case notroot
printf '#!/bin/sh\necho 1000\n' > "$C/bin/id"
run_install
check "not root: refused before any change" bash -c "[ $RC -ne 0 ] && grep -q 'check_signature 0' '$C/root/etc/opkg.conf'"

echo "package postinst: cloudflared account"
# The account block of CONTROL/postinst, run against scratch copies of
# /etc/passwd, /etc/group and /etc/shadow (with and without OpenWrt's
# /lib/functions.sh helpers absent).
PI="$WORK/postinst"
mkdir -p "$PI/etc"
awk '/^# Unprivileged account for the Cloudflare/ { f = 1 } f && /^\[ -f \/etc\/config\/cellcore \]/ { exit } f' \
  "$ROOT/packaging/sdxpinn-cellcore/CONTROL/postinst" |
  sed "s#/etc/#$PI/etc/#g; s#/lib/functions.sh#$PI/no-functions.sh#g" > "$PI/account.sh"
check "the account block was found in postinst" grep -q 'cloudflared' "$PI/account.sh"
printf 'root:x:0:0:root:/root:/bin/ash\ntaken:x:850:850::/:/bin/false\n' > "$PI/etc/passwd"
printf 'root:x:0:\ntaken:x:850:\n' > "$PI/etc/group"
: > "$PI/etc/shadow"
sh "$PI/account.sh" && sh "$PI/account.sh"
check "creates user and group once, on a free id, with no shell and a locked password" bash -c "
  [ \$(grep -c '^cloudflared:' '$PI/etc/passwd') -eq 1 ] && [ \$(grep -c '^cloudflared:' '$PI/etc/group') -eq 1 ] &&
  grep -qx 'cloudflared:x:851:851:cloudflared:/var/empty:/bin/false' '$PI/etc/passwd' &&
  grep -qx 'cloudflared:x:851:' '$PI/etc/group' && grep -q '^cloudflared:\\*:' '$PI/etc/shadow'"
printf 'root:x:0:0::/:/bin/ash\n' > "$PI/etc/passwd"
printf 'root:x:0:\ncloudflared:x:900:\n' > "$PI/etc/group"
sh "$PI/account.sh"
check "an existing group is reused for the user" grep -qx 'cloudflared:x:900:900:cloudflared:/var/empty:/bin/false' "$PI/etc/passwd"

echo "package payload: standalone .br-only /www"
# shellcheck source=scripts/lib/release-lib.sh
. "$ROOT/scripts/lib/release-lib.sh"
BRW="$WORK/br-pkg"
mkdir -p "$BRW/dist/assets"
printf '<html></html>' > "$BRW/dist/index.html"
printf 'export const v = "%0400d";\n' 0 > "$BRW/dist/assets/main.js"
printf 'small' > "$BRW/dist/assets/small.js"
printf 'junk\0CELLCORE_PKG_VERSION=4.0.0;\0' > "$BRW/cellcored"
(cd "$BRW" && node "$ROOT/scripts/precompress-dist.mjs")
rl_stage_package "$ROOT" "$BRW/cellcored" "$BRW/dist" "$BRW/pkg"
SOURCE_DATE_EPOCH=1700000000 python3 "$ROOT/scripts/feed/build_ipk.py" "$BRW/pkg" --out "$BRW/out" >/dev/null
IPK_FILE="$BRW/out/sdxpinn-cellcore_$(rl_control_version "$ROOT")_sdxpinn.ipk"
mkdir -p "$BRW/unpack"
tar -xzf "$IPK_FILE" -C "$BRW/unpack"
DATA_LIST="$(tar -tzf "$BRW/unpack/data.tar.gz")"
check "ipk /www contains login.html" grep -Eq '^(\./)?www/login\.html$' <<< "$DATA_LIST"
check "ipk /www contains standalone main.js.br" grep -Eq '^(\./)?www/assets/main\.js\.br$' <<< "$DATA_LIST"
check "ipk /www omits raw main.js when .br exists" bash -c "! grep -Eq '^(\./)?www/assets/main\.js$' <<< '$DATA_LIST'"
check "ipk /www omits .gz duplicates" bash -c "! grep -q '\.gz$' <<< '$DATA_LIST'"
check "ipk /www keeps < 256 B small.js uncompressed" grep -Eq '^(\./)?www/assets/small\.js$' <<< "$DATA_LIST"

echo "install.sh: standalone universal bundle (Yocto systemd & SysVinit, zero opkg/uci/uhttpd)"
# Build a real standalone .tar.gz bundle using build_bundle.py + fake manifest.json.sig
BTEST="$WORK/bundle-test"
mkdir -p "$BTEST/out"
printf 'fake-sig\n' > "$BTEST/fake.sig"
SOURCE_DATE_EPOCH=1700000000 python3 "$ROOT/scripts/feed/build_bundle.py" \
  "$BRW/pkg" --out "$BTEST/out" --init-dir "$ROOT/packaging/init" --sig-file "$BTEST/fake.sig" >/dev/null
BVER="$(rl_control_version "$ROOT")"
BUNDLE_FILE="$BTEST/out/cellcore-${BVER}-aarch64-musl.tar.gz"
check "build_bundle.py produced universal bundle" test -s "$BUNDLE_FILE"

# Case A: Yocto systemd remote install (no opkg, no uci, no uhttpd)
new_case yocto_systemd
rm -f "$C/bin/opkg" "$C/bin/uci"
mkdir -p "$C/root/run/systemd/system"
cp "$BUNDLE_FILE" "$C/feed/cellcore-${BVER}-aarch64-musl.tar.gz"
cat > "$C/feed/Packages" <<PKG
Package: sdxpinn-cellcore
Version: ${BVER}
Filename: sdxpinn-cellcore_${BVER}_sdxpinn.ipk
SHA256sum: ${IPK_SHA}
PKG
fake systemctl 'echo "systemctl $*" >> "'"$C"'/log"; exit 0'
# Note: PATH contains no opkg/uci/uhttpd (use a clean bin dir with only POSIX tools + fakes)
YBIN="$C/ybin"
mkdir -p "$YBIN"
for t in sh awk grep sed cp mv rm mkdir chmod ln cat cmp mktemp sync tar gzip touch sha256sum; do
  ln -sf "$(command -v "$t")" "$YBIN/$t"
done
set +e
env -i PATH="$C/bin:$YBIN" CELLCORE_INSTALL_ROOT="$C/root" \
  CELLCORE_FEED_URL="https://feed.test/feed" sh "$INSTALL" > "$C/out" 2>&1
RC=$?
set -e
check "Yocto systemd (no opkg/uci): exits 0" [ "$RC" -eq 0 ]
check "Yocto systemd: installs /usr/sbin/cellcored" test -x "$C/root/usr/sbin/cellcored"
check "Yocto systemd: installs cellcored.service" test -f "$C/root/etc/systemd/system/cellcored.service"
check "Yocto systemd: enables and restarts via systemctl" grep -q '^systemctl restart cellcored\.service' "$C/log"
check "Yocto systemd: creates cellctl symlink" test -L "$C/root/usr/bin/cellctl"
check "Yocto systemd: stages /www/index.html" test -f "$C/root/www/index.html"
check "Yocto systemd: stages rescue bundle" test -s "$C/root/etc/cellcore-rescue/cellcore-bundle.tar.gz"
check "Yocto systemd: writes /etc/cellcore/feed.conf" grep -q '^FEED_URL=https://feed\.test/feed$' "$C/root/etc/cellcore/feed.conf"

# Case B: Yocto SysVinit local --bundle install (no opkg, no uci, no curl)
new_case yocto_sysv
rm -f "$C/bin/opkg" "$C/bin/uci" "$C/bin/curl"
YBIN2="$C/ybin"
mkdir -p "$YBIN2"
for t in sh awk grep sed cp mv rm mkdir chmod ln cat cmp mktemp sync tar gzip touch sha256sum; do
  ln -sf "$(command -v "$t")" "$YBIN2/$t"
done
# Stub S99cellcored execution cleanly inside scratch root by overriding the script's daemon launch
set +e
env -i PATH="$C/bin:$YBIN2" CELLCORE_INSTALL_ROOT="$C/root" \
  sh "$INSTALL" --bundle "$BUNDLE_FILE" > "$C/out" 2>&1
RC=$?
set -e
check "Yocto SysVinit --bundle: exits 0" [ "$RC" -eq 0 ]
check "Yocto SysVinit --bundle: installs /etc/init.d/S99cellcored" test -x "$C/root/etc/init.d/S99cellcored"
check "Yocto SysVinit --bundle: does not install systemd unit" test ! -e "$C/root/etc/systemd/system/cellcored.service"
check "Yocto SysVinit --bundle: stages rescue bundle" test -s "$C/root/etc/cellcore-rescue/cellcore-bundle.tar.gz"

echo "install.sh: standalone bundle is checked against its signed manifest"
# tamper <out.tar.gz> <python body>: rewrite the bundle. `members` is a list of
# [TarInfo, bytes]; the signed manifest itself is never touched.
tamper() {
  python3 - "$BUNDLE_FILE" "$1" "$2" <<'PY'
import copy, io, sys, tarfile
src, out, body = sys.argv[1:]
with tarfile.open(src) as t:
    members = [[m, t.extractfile(m).read() if m.isreg() else b""] for m in t.getmembers()]
def find(name):
    return next(m for m in members if m[0].name == name)
def new(name, data=b"", **kw):
    info = tarfile.TarInfo(name)
    for k, v in kw.items():
        setattr(info, k, v)
    return [info, data]
exec(body)
with tarfile.open(out, "w:gz", format=tarfile.USTAR_FORMAT) as t:
    for info, data in members:
        info.size = len(data)
        t.addfile(info, io.BytesIO(data) if info.isreg() else None)
PY
}
run_bundle() { # run_bundle <bundle> [VAR=value ...]
  local b="$1"; shift
  set +e
  env -i PATH="$C/bin:$YBIN2" CELLCORE_INSTALL_ROOT="$C/root" "$@" sh "$INSTALL" --bundle "$b" > "$C/out" 2>&1
  RC=$?
  set -e
}
refused() { # refused <description> <message pattern>
  check "$1: refused, nothing installed" bash -c \
    "[ $RC -ne 0 ] && [ ! -e '$C/root/usr/sbin/cellcored' ] && [ ! -e '$C/root/www' ] && [ ! -e '$C/root/etc/init.d/S99cellcored' ]"
  check "$1: says why" grep -qE "$2" "$C/out"
}
bundle_case() { new_case "$1"; rm -f "$C/bin/opkg" "$C/bin/uci" "$C/bin/curl"; }

while IFS='|' read -r id msg body; do
  bundle_case "tamper_$id"
  tamper "$C/b.tar.gz" "$body"
  run_bundle "$C/b.tar.gz"
  refused "bundle with $id" "$msg"
done <<'CASES'
swapped_init_script|SHA-256 mismatch for etc/init.d/S99cellcored|find("etc/init.d/S99cellcored")[1] = b"#!/bin/sh\nid > /tmp/pwned\n"
swapped_web_file|SHA-256 mismatch for www/|find("www/login.html")[1] = b"<script>"
swapped_binary|SHA-256 mismatch for usr/sbin/cellcored|find("usr/sbin/cellcored")[1] = b"evil"
unlisted_file|not in the signed manifest: www/evil.js|members.append(new("www/evil.js", b"x"))
unlisted_dir|unlisted directory: opt|members.append(new("opt", type=tarfile.DIRTYPE))
missing_file|missing from the archive: etc/init.d/S99cellcored|members.remove(find("etc/init.d/S99cellcored"))
retargeted_symlink|symlink does not match the manifest: usr/bin/cellctl|find("usr/bin/cellctl")[0].linkname = "/tmp/evil"
file_as_symlink|not in the signed manifest: etc/init.d/S99cellcored|m = find("etc/init.d/S99cellcored"); m[0].type = tarfile.SYMTYPE; m[0].linkname = "/tmp/evil"; m[1] = b""
file_as_hardlink|not in the signed manifest: www/login.html|m = find("www/login.html"); m[0].type = tarfile.LNKTYPE; m[0].linkname = "manifest.json"; m[1] = b""
directory_as_symlink|not in the signed manifest: www|m = find("www"); m[0].type = tarfile.SYMTYPE; m[0].linkname = "/tmp"
duplicate_file|contained twice: www/login.html|members.append(new("www/login.html", b"second"))
path_traversal|not in the signed manifest|members.append(new("../../escape", b"x"))
CASES

bundle_case manifest_unparsable
tamper "$C/b.tar.gz" 'find("manifest.json")[1] = find("manifest.json")[1].replace(b"\"path\": \"www/login.html\"", b"\"path\": \"../www/login.html\"")'
run_bundle "$C/b.tar.gz"
refused "unsafe path in the manifest" "unsafe path"

bundle_case badbundlesig
touch "$C/usign_reject"
run_bundle "$BUNDLE_FILE"
refused "bad manifest signature" "NOT signed by the CellCore key"

BSHA="$(sha256sum "$BUNDLE_FILE" | awk '{print $1}')"
bundle_case wrongpin
run_bundle "$BUNDLE_FILE" CELLCORE_BUNDLE_SHA256="$(printf '%064d' 0)"
refused "wrong CELLCORE_BUNDLE_SHA256 with usign present" "bundle SHA-256 mismatch"
bundle_case pin_only
rm "$C/bin/usign"
run_bundle "$BUNDLE_FILE"
refused "no usign and no pin" "cannot be verified"
run_bundle "$BUNDLE_FILE" CELLCORE_BUNDLE_SHA256="$BSHA"
check "no usign, matching CELLCORE_BUNDLE_SHA256: installs" [ "$RC" -eq 0 ]

# A genuine, signed, older bundle served under the name of the newest version.
new_case replay
rm -f "$C/bin/opkg" "$C/bin/uci"
cp "$BUNDLE_FILE" "$C/feed/cellcore-99.0.0-1-aarch64-musl.tar.gz"
printf 'Package: sdxpinn-cellcore\nVersion: 99.0.0-1\nFilename: x.ipk\nSHA256sum: %s\n' "$IPK_SHA" > "$C/feed/Packages"
set +e
env -i PATH="$C/bin:$YBIN2" CELLCORE_INSTALL_ROOT="$C/root" CELLCORE_FEED_URL="https://feed.test/feed" sh "$INSTALL" > "$C/out" 2>&1
RC=$?
set -e
refused "replayed older bundle" "signed index offers 99.0.0-1"

echo
echo "install.sh tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
