#!/bin/sh
# CellCore installer for a Quectel SDX75 (sdxpinn) OpenWrt modem that already
# has a writable overlay. Run it on the modem as root, after checking the
# script's SHA-256 against the value published with the release (README).
#
# Nothing is installed on trust of the transport. The script:
#   1. writes the CellCore feed key that is embedded below and turns on opkg
#      signature checking (`option check_signature`);
#   2. downloads the feed index and its signature and verifies them with
#      usign against that key, and stops if usign is missing;
#   3. takes the package file name and SHA-256 from the verified index,
#      downloads that exact .ipk, checks the hash, and only then installs it;
#   4. waits for the daemon to answer with the installed version and exits
#      non-zero with recovery steps when it does not;
#   5. keeps the verified package as the rescue package the OTA rollback and
#      the boot watchdog restore from.
set -eu

FEED_NAME="CellCore-repo"
PKG="sdxpinn-cellcore"
DEFAULT_FEED_URL="https://raw.githubusercontent.com/GizmoTickler/CellCore/main/feed"
FEED_URL="${CELLCORE_FEED_URL:-$DEFAULT_FEED_URL}"

# The only key CellCore packages are accepted from. Fingerprint (key id):
# 14647e6bee9674ba. The same key is compiled into cellcored (ota.rs).
PUBKEY_ID="14647e6bee9674ba"
PUBKEY_COMMENT="untrusted comment: CellCore SDXPINN opkg feed"
PUBKEY_B64="RWQUZH5r7pZ0ulLC3JfaotxtUoYnUmTrN5IzN8RmZXI1xGURn1z+EKfl"

# File-system prefix, empty on a modem. scripts/tests/test-install.sh sets it
# to run this script against a scratch directory.
R="${CELLCORE_INSTALL_ROOT:-}"
OPKG_CONF="$R/etc/opkg.conf"
CUSTOM_FEEDS="$R/etc/opkg/customfeeds.conf"
KEY_DIR="$R/etc/opkg/keys"
KEY_FILE="$KEY_DIR/$PUBKEY_ID"
RESCUE_DIR="$R/etc/cellcore-rescue"

die() {
    echo "ERROR: $*" >&2
    exit 1
}

validate_feed_url() {
    url="$1"
    [ -n "$url" ] && [ "${#url}" -le 512 ] || die "invalid CELLCORE_FEED_URL (empty or too long)"
    if printf '%s' "$url" | LC_ALL=C grep -q "[^A-Za-z0-9._~:/@%+-]"; then
        die "invalid CELLCORE_FEED_URL (only A-Za-z0-9._~:/@%+- are allowed)"
    fi
    case "$url" in
        https://?*) ;;
        *) die "invalid CELLCORE_FEED_URL (must start with https://)" ;;
    esac
    case "$url" in
        *@*) die "invalid CELLCORE_FEED_URL (must not contain user info)" ;;
    esac
}

fetch() {
    # fetch <url> <output file>
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --connect-timeout 15 --max-time 300 -o "$2" "$1"
    elif command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -q -T 60 -O "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 60 -O "$2" "$1"
    else
        die "no downloader found (curl, uclient-fetch or wget)"
    fi
}

echo "=== CellCore SDX75 installer ==="

[ "$(id -u)" -eq 0 ] || die "run as root on the modem"
validate_feed_url "$FEED_URL"
for tool in opkg sha256sum awk; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done
command -v usign >/dev/null 2>&1 ||
    die "usign not found: the feed signature cannot be verified, so nothing was installed (opkg install usign, or use bootstrap.sh from a computer)"

mkdir -p "$R/etc/opkg" "$KEY_DIR" 2>/dev/null ||
    die "cannot write under /etc: enable a writable overlay first (bootstrap.sh), then re-run"
if ! touch "$R/etc/.cellcore_rw_test" 2>/dev/null; then
    die "root filesystem is read-only: enable a writable overlay first (bootstrap.sh), then re-run"
fi
rm -f "$R/etc/.cellcore_rw_test"
touch "$OPKG_CONF" "$CUSTOM_FEEDS"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# 1. Feed key: always (re)write it, so a file that was there before with other
#    content cannot stay in place, then read it back.
printf '%s\n%s\n' "$PUBKEY_COMMENT" "$PUBKEY_B64" > "$WORK/key"
cp "$WORK/key" "$KEY_FILE"
cmp -s "$WORK/key" "$KEY_FILE" || die "could not install the CellCore feed key at $KEY_FILE"
echo "Feed key ${PUBKEY_ID} installed."

# 2. opkg must verify signatures for every feed from now on.
grep -vE '^[[:space:]]*option[[:space:]]+check_signature([[:space:]]|$)' "$OPKG_CONF" > "$WORK/opkg.conf" || true
echo 'option check_signature' >> "$WORK/opkg.conf"
cat "$WORK/opkg.conf" > "$OPKG_CONF"
grep -qE '^option check_signature$' "$OPKG_CONF" || die "could not enable opkg signature checking in $OPKG_CONF"

# 3. Feed entry.
grep -v "^src/gz[[:space:]]\+${FEED_NAME}[[:space:]]" "$CUSTOM_FEEDS" > "$WORK/feeds" || true
printf 'src/gz %s %s\n' "$FEED_NAME" "$FEED_URL" >> "$WORK/feeds"
cat "$WORK/feeds" > "$CUSTOM_FEEDS"

# 4. Verify the index ourselves before anything from it is used.
echo "Downloading and verifying the feed index..."
fetch "$FEED_URL/Packages" "$WORK/Packages" || die "could not download $FEED_URL/Packages"
fetch "$FEED_URL/Packages.sig" "$WORK/Packages.sig" || die "could not download $FEED_URL/Packages.sig"
usign -V -m "$WORK/Packages" -x "$WORK/Packages.sig" -p "$KEY_FILE" ||
    die "the feed index is NOT signed by the CellCore key ${PUBKEY_ID}; nothing was installed"
echo "Feed index signature OK (key ${PUBKEY_ID})."

# 5. Newest sdxpinn-cellcore entry of the verified index: version, file, hash.
awk -v pkg="$PKG" '
    function flush() { if (name == pkg && ver != "" && file != "" && sha != "") print ver, file, sha; name = ver = file = sha = "" }
    /^Package:/   { flush(); name = $2 }
    /^Version:/   { ver = $2 }
    /^Filename:/  { file = $2 }
    /^SHA256sum:/ { sha = $2 }
    /^$/          { flush() }
    END           { flush() }
' "$WORK/Packages" > "$WORK/candidates"
BEST_VER=""
BEST_FILE=""
BEST_SHA=""
while read -r ver file sha; do
    if [ -z "$BEST_VER" ] || opkg compare-versions "$ver" '>>' "$BEST_VER"; then
        BEST_VER="$ver"
        BEST_FILE="$file"
        BEST_SHA="$sha"
    fi
done < "$WORK/candidates"
[ -n "$BEST_VER" ] || die "the verified feed index has no ${PKG} entry"
case "$BEST_FILE" in
    */* | *..* | -*) die "the feed index names an unsafe package file: $BEST_FILE" ;;
    "${PKG}"_*.ipk) ;;
    *) die "the feed index names an unexpected package file: $BEST_FILE" ;;
esac
printf '%s' "$BEST_SHA" | grep -qE '^[0-9a-f]{64}$' || die "the feed index has no valid SHA-256 for $BEST_FILE"

# 6. Package lists for dependency resolution. With check_signature on, opkg
#    verifies each list itself and drops one that does not verify. `opkg
#    update` exits non-zero when any single feed fails, which must not stop
#    the install of a file that is already pinned by the verified index: if
#    a dependency really is unavailable, `opkg install` below fails by itself.
echo "Updating opkg package lists..."
if ! opkg update; then
    echo "WARNING: opkg update reported a failure (a configured feed is unreachable or its signature did not verify)." >&2
    echo "         Continuing: ${PKG} ${BEST_VER} is pinned by the signed CellCore index." >&2
fi

# 7. Download exactly the file the verified index names, check it, install it.
echo "Downloading ${BEST_FILE}..."
fetch "$FEED_URL/$BEST_FILE" "$WORK/$BEST_FILE" || die "could not download $FEED_URL/$BEST_FILE"
GOT_SHA=$(sha256sum "$WORK/$BEST_FILE" | awk '{print $1}')
[ "$GOT_SHA" = "$BEST_SHA" ] ||
    die "SHA-256 of ${BEST_FILE} is ${GOT_SHA}, the signed index says ${BEST_SHA}; nothing was installed"
echo "Package SHA-256 OK. Installing ${PKG} ${BEST_VER}..."
opkg install "$WORK/$BEST_FILE" || die "opkg install failed"

# 8. The package's postinst always exits 0, so ask the daemon itself.
echo "Waiting for the CellCore daemon..."
tries=0
ok=0
while [ "$tries" -lt 20 ]; do
    if cellctl verify --expect-wan 0 --expect-version "$BEST_VER" --timeout 4; then
        ok=1
        break
    fi
    tries=$((tries + 1))
    sleep 3
done
if [ "$ok" -ne 1 ]; then
    cat >&2 <<EOF
ERROR: ${PKG} ${BEST_VER} is installed but the daemon did not report healthy.
  Look at the log:      logread -e cellcored | tail -n 50
  Try a restart:        /etc/init.d/cellcored restart && cellctl verify
  Remove it again:      opkg remove ${PKG}
EOF
    exit 1
fi

# 9. Keep the package that was just verified and proven healthy as the rescue
#    package. The version file is removed first and written last, so it never
#    names a version other than the package next to it.
if mkdir -p "$RESCUE_DIR" && rm -f "$RESCUE_DIR/cellcore.version" &&
    cp -f "$WORK/$BEST_FILE" "$RESCUE_DIR/cellcore.ipk.tmp" &&
    mv -f "$RESCUE_DIR/cellcore.ipk.tmp" "$RESCUE_DIR/cellcore.ipk" &&
    printf '%s\n' "$BEST_VER" > "$RESCUE_DIR/cellcore.version"; then
    echo "Rescue package staged at /etc/cellcore-rescue/cellcore.ipk (${BEST_VER})."
else
    rm -f "$RESCUE_DIR/cellcore.ipk.tmp"
    echo "WARNING: could not stage the rescue package under /etc/cellcore-rescue; a failed update will be rolled back from a snapshot instead." >&2
fi

echo "Done. Open https://$(uci -q get network.lan.ipaddr || echo 192.168.225.1)/"
