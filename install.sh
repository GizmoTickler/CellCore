#!/bin/sh
# Universal CellCore installer for Qualcomm SDX75/SDX72/SDX65 modems running
# OpenWrt (opkg + procd) or Yocto/Embedded Linux (systemd or SysVinit, zero
# opkg/uci/uhttpd required).
#
# Run as root on the modem, after checking this script's SHA-256 against the
# value published in README.md:
#   sh install.sh [--bundle /path/to/cellcore-<ver>-aarch64-musl.tar.gz]
#
# Nothing is installed on trust of the transport:
#   * OpenWrt (opkg present): writes the embedded CellCore usign key, enables
#     `option check_signature`, verifies Packages + Packages.sig with usign,
#     downloads the pinned .ipk, checks its SHA-256, installs via opkg, waits
#     for `cellctl verify`, and stages the rescue package.
#   * Yocto / Standalone (no opkg, or --bundle): verifies Packages.sig and/or
#     manifest.json.sig inside the universal .tar.gz bundle with usign against
#     the embedded key, requires the archive to hold exactly the files and
#     symlinks that manifest lists, checks every file SHA-256 (and, for a
#     download, that the version is the one the signed index offers), installs
#     /usr/sbin/cellcored, CLI symlinks, /www, and the matching init service
#     (procd, systemd, or SysVinit), waits for `cellctl verify`, and stages
#     the rescue bundle. CELLCORE_BUNDLE_SHA256 pins the bundle file itself: it
#     is checked whenever set, and is required when usign is missing.
set -eu

FEED_NAME="CellCore-repo"
PKG="sdxpinn-cellcore"
BUNDLE_ARCH="aarch64-musl"
DEFAULT_FEED_URL="https://raw.githubusercontent.com/GizmoTickler/CellCore/main/feed"
FEED_URL="${CELLCORE_FEED_URL:-$DEFAULT_FEED_URL}"
BUNDLE_PATH=""
INSTALL_MODE="${CELLCORE_INSTALL_MODE:-auto}"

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
CELLCORE_DIR="$R/etc/cellcore"
RESCUE_DIR="$R/etc/cellcore-rescue"

die() {
    echo "ERROR: $*" >&2
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --bundle)
            [ $# -ge 2 ] || die "--bundle requires a file path"
            BUNDLE_PATH="$2"
            INSTALL_MODE="bundle"
            shift 2
            ;;
        --help|-h)
            echo "Usage: $0 [--bundle /path/to/cellcore-<ver>-aarch64-musl.tar.gz]"
            exit 0
            ;;
        *)
            die "unknown argument: $1"
            ;;
    esac
done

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

# Pure POSIX awk version comparison: exits 0 if $1 > $2 (numeric dotted/hyphenated).
ver_gt() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        na = split(a, pa, /[^0-9]+/)
        nb = split(b, pb, /[^0-9]+/)
        n = (na > nb) ? na : nb
        for (i = 1; i <= n; i++) {
            va = (i <= na && pa[i] != "") ? pa[i] + 0 : 0
            vb = (i <= nb && pb[i] != "") ? pb[i] + 0 : 0
            if (va != vb) exit (va > vb) ? 0 : 1
        }
        exit (a > b) ? 0 : 1
    }'
}

detect_init() {
    if [ -f "$R/etc/rc.common" ]; then
        echo "procd"
    elif [ -d "$R/run/systemd/system" ] || [ -d "$R/usr/lib/systemd/system" ] || [ -d "$R/lib/systemd/system" ]; then
        echo "systemd"
    else
        echo "sysvinit"
    fi
}

lan_ip() {
    if command -v uci >/dev/null 2>&1; then
        ip_val=$(uci -q get network.lan.ipaddr 2>/dev/null || true)
        if [ -n "$ip_val" ]; then
            printf '%s\n' "$ip_val"
            return 0
        fi
    fi
    echo "192.168.225.1"
}

wait_for_daemon() {
    want_ver="$1"
    init_kind="$2"
    echo "Waiting for the CellCore daemon..."
    tries=0
    ok=0
    while [ "$tries" -lt 20 ]; do
        if cellctl verify --expect-wan 0 --expect-version "$want_ver" --timeout 4; then
            ok=1
            break
        fi
        tries=$((tries + 1))
        sleep 3
    done
    if [ "$ok" -ne 1 ]; then
        cat >&2 <<EOF
ERROR: ${PKG} ${want_ver} is installed but the daemon did not report healthy.
EOF
        case "$init_kind" in
            systemd)
                cat >&2 <<EOF
  Look at the log:      journalctl -u cellcored -n 50
  Try a restart:        systemctl restart cellcored && cellctl verify
EOF
                ;;
            sysvinit)
                cat >&2 <<EOF
  Look at the log:      tail -n 50 /var/log/cellcored.log
  Try a restart:        /etc/init.d/S99cellcored restart && cellctl verify
EOF
                ;;
            *)
                cat >&2 <<EOF
  Look at the log:      logread -e cellcored | tail -n 50
  Try a restart:        /etc/init.d/cellcored restart && cellctl verify
  Remove it again:      opkg remove ${PKG}
EOF
                ;;
        esac
        exit 1
    fi
}

# Check the bundle against its (already trusted) manifest and unpack it into
# $WORK/unpack. The member list is checked before anything is extracted, so no
# unlisted path, retargeted symlink, duplicate or special file is ever written.
unpack_verified_bundle() {
    bundle_file="$1"
    manifest="$2"

    # manifest.json is written by build_bundle.py (json.dumps, indent=2), one
    # key per line. Emits "file <sha256> <path>" and "link <target> <path>";
    # anything that does not look exactly like that is an error, never skipped.
    awk '
        function bad(why) { print "ERROR: manifest.json: " why > "/dev/stderr"; failed = 1; exit 1 }
        function safe(p) {
            return p ~ /^[A-Za-z0-9_][A-Za-z0-9._@+\/-]*$/ && p !~ /(^|\/)\.\.?(\/|$)/ && p !~ /\/\// && p !~ /\/$/
        }
        /^  "files": \[/    { sec = "file"; if ($0 ~ /\]/) sec = ""; next }
        /^  "symlinks": \[/ { sec = "link"; if ($0 ~ /\]/) sec = ""; next }
        /^  \]/             { sec = ""; next }
        sec == ""           { next }
        /^    \{/           { path = value = ""; next }
        /^      "path": "/  { split($0, f, "\""); path = f[4]; next }
        sec == "file" && /^      "sha256": "/ { split($0, f, "\""); value = f[4]; next }
        sec == "link" && /^      "target": "/ { split($0, f, "\""); value = f[4]; next }
        sec == "file" && /^      "(mode|size)": / { next }
        /^    \}/ {
            if (!safe(path)) bad("unsafe path: " path)
            if (path in seen) bad("listed twice: " path)
            seen[path] = 1
            if (sec == "file" && (length(value) != 64 || value ~ /[^0-9a-f]/)) bad("no valid sha256 for " path)
            if (sec == "link" && value !~ /^[A-Za-z0-9._\/-]+$/) bad("unsafe symlink target for " path)
            print sec, value, path
            n[sec]++
            next
        }
        { bad("unexpected line: " $0) }
        END { if (!failed && !n["file"]) bad("lists no files") }
    ' "$manifest" > "$WORK/expected" || die "bundle manifest could not be read; nothing was installed"

    # Names from -t, type and symlink target from -tv: same members, same order.
    tar -tzf "$bundle_file" > "$WORK/names" || die "failed to list bundle $bundle_file"
    tar -tvzf "$bundle_file" > "$WORK/verbose" || die "failed to list bundle $bundle_file"
    awk '
        function bad(why) { print "ERROR: bundle: " why > "/dev/stderr"; failed = 1; exit 1 }
        FILENAME == ARGV[1] {
            kind[$3] = $1; value[$3] = $2
            d = $3
            while (sub(/\/[^\/]*$/, "", d)) dir[d] = 1
            next
        }
        FILENAME == ARGV[2] { name[++names] = $0; next }
        {
            i++
            if (i > names) bad("unreadable member list")
            p = name[i]; type = substr($0, 1, 1)
            sub(/\/$/, "", p)
            if (type == "d") { if (!(p in dir)) bad("unlisted directory: " p); next }
            if (p in seen) bad("contained twice: " p)
            seen[p] = 1
            if (p == "manifest.json" || p == "manifest.json.sig") { if (type != "-") bad(p " is not a regular file"); next }
            if (type == "-" && kind[p] == "file") next
            if (type == "l" && kind[p] == "link") {
                want = p " -> " value[p]
                if (substr($0, length($0) - length(want)) != " " want) bad("symlink does not match the manifest: " p)
                next
            }
            bad("not in the signed manifest: " p)
        }
        END {
            if (failed) exit 1
            if (i != names) bad("unreadable member list")
            for (p in kind) if (kind[p] != "" && !(p in seen)) bad("missing from the archive: " p)
        }
    ' "$WORK/expected" "$WORK/names" "$WORK/verbose" ||
        die "bundle contents do not match its signed manifest; nothing was installed"

    mkdir -p "$WORK/unpack"
    tar -xzf "$bundle_file" -C "$WORK/unpack" || die "failed to extract bundle $bundle_file"
    [ "$(sha256sum < "$manifest")" = "$(sha256sum < "$WORK/unpack/manifest.json")" ] ||
        die "bundle manifest changed while unpacking; nothing was installed"
    while read -r kind value path; do
        [ "$kind" = "file" ] || continue
        [ -f "$WORK/unpack/$path" ] && [ ! -L "$WORK/unpack/$path" ] ||
            die "bundle file $path is not a regular file; nothing was installed"
        got_sha=$(sha256sum "$WORK/unpack/$path" | awk '{print $1}')
        [ "$got_sha" = "$value" ] ||
            die "SHA-256 mismatch for $path (got $got_sha, manifest says $value); nothing was installed"
    done < "$WORK/expected"
}

# Verify and install a universal standalone .tar.gz bundle (zero opkg/uci/uhttpd).
install_standalone_bundle() {
    bundle_file="$1"
    key_file="$2"
    want_ver="${3:-}" # version the signed index offers; empty for a local --bundle
    [ -s "$bundle_file" ] || die "bundle file not found or empty: $bundle_file"

    if [ -n "${CELLCORE_BUNDLE_SHA256:-}" ]; then
        got_bsha=$(sha256sum "$bundle_file" | awk '{print $1}')
        [ "$got_bsha" = "$CELLCORE_BUNDLE_SHA256" ] ||
            die "bundle SHA-256 mismatch (got $got_bsha, expected $CELLCORE_BUNDLE_SHA256)"
        echo "Bundle SHA-256 OK (pinned via CELLCORE_BUNDLE_SHA256)."
    elif ! command -v usign >/dev/null 2>&1; then
        die "usign not found and CELLCORE_BUNDLE_SHA256 not set: bundle cannot be verified, so nothing was installed"
    fi

    # Only the manifest and its signature leave the archive before they verify.
    mkdir -p "$WORK/meta"
    manifest="$WORK/meta/manifest.json"
    tar -xzf "$bundle_file" -C "$WORK/meta" manifest.json 2>/dev/null || true
    tar -xzf "$bundle_file" -C "$WORK/meta" manifest.json.sig 2>/dev/null || true
    [ -s "$manifest" ] && [ ! -L "$manifest" ] || die "bundle is missing manifest.json"
    if command -v usign >/dev/null 2>&1; then
        [ -s "$manifest.sig" ] && [ ! -L "$manifest.sig" ] || die "bundle is missing manifest.json.sig"
        usign -V -m "$manifest" -x "$manifest.sig" -p "$key_file" ||
            die "bundle manifest.json.sig is NOT signed by the CellCore key ${PUBKEY_ID}; nothing was installed"
        echo "Bundle manifest signature OK (key ${PUBKEY_ID})."
    fi

    # Top-level manifest fields, using POSIX awk (zero jq/python).
    BEST_VER=$(awk -F'"' '/^  "version": "/ { print $4; exit }' "$manifest")
    BIN_SHA=$(awk -F'"' '/^  "binarySha256": "/ { print $4; exit }' "$manifest")
    [ "$(awk -F'"' '/^  "package": "/ { print $4; exit }' "$manifest")" = "$PKG" ] || die "bundle is not a ${PKG} bundle"
    printf '%s' "$BEST_VER" | grep -qE '^[0-9][A-Za-z0-9.+~-]*$' || die "manifest.json has no valid version"
    printf '%s' "$BIN_SHA" | grep -qE '^[0-9a-f]{64}$' || die "manifest.json has invalid binarySha256"
    [ -z "$want_ver" ] || [ "$BEST_VER" = "$want_ver" ] ||
        die "the bundle is version $BEST_VER, but the signed index offers $want_ver; nothing was installed"

    unpack_verified_bundle "$bundle_file" "$manifest"
    grep -qx "file $BIN_SHA usr/sbin/cellcored" "$WORK/expected" ||
        die "manifest.json does not list usr/sbin/cellcored with its binarySha256; nothing was installed"
    echo "All bundle files match the manifest. Installing CellCore ${BEST_VER}..."

    mkdir -p "$R/usr/sbin" "$R/usr/bin" "$R/etc/cellcore" "$R/tmp/cellcore/signal_graphs" "$R/var/run"

    # Stage /www atomically
    if [ -d "$WORK/unpack/www" ]; then
        rm -rf "$R/www.new" "$R/www.prev"
        cp -a "$WORK/unpack/www" "$R/www.new"
        [ -f "$R/www.new/login.html" ] && cp -f "$R/www.new/login.html" "$R/www.new/index.html"
        [ -f "$R/www/index.html.old" ] && cp -f "$R/www/index.html.old" "$R/www.new/index.html.old"
        [ -d "$R/www" ] && mv "$R/www" "$R/www.prev"
        mv "$R/www.new" "$R/www"
        rm -rf "$R/www.prev"
    fi

    # Stage /usr/sbin/cellcored atomically
    cp -f "$WORK/unpack/usr/sbin/cellcored" "$R/usr/sbin/cellcored.new"
    chmod 0755 "$R/usr/sbin/cellcored.new"
    mv -f "$R/usr/sbin/cellcored.new" "$R/usr/sbin/cellcored"

    # CLI symlinks
    ln -sf cellcored "$R/usr/sbin/r10-modem-ctl"
    ln -sf cellcored "$R/usr/sbin/modem-ctl"
    ln -sf ../sbin/cellcored "$R/usr/bin/cellctl"
    ln -sf ../sbin/cellcored "$R/usr/bin/quecctl"
    ln -sf ../sbin/cellcored "$R/usr/bin/menu"

    # Persist CellCore feed config & public key for native Rust OTA
    cp -f "$key_file" "$CELLCORE_DIR/usign.pub"
    printf 'FEED_URL=%s\n' "$FEED_URL" > "$CELLCORE_DIR/feed.conf"

    INIT_KIND=$(detect_init)
    echo "Detected init system: ${INIT_KIND}"
    # Keep the cellular session up across the restart below; harmless without one.
    "$R/usr/sbin/cellcored" hold-session </dev/null >/dev/null 2>&1 || true
    case "$INIT_KIND" in
        procd)
            mkdir -p "$R/etc/init.d"
            if [ -f "$WORK/unpack/etc/init.d/cellcored" ]; then
                cp -f "$WORK/unpack/etc/init.d/cellcored" "$R/etc/init.d/cellcored"
                chmod 0755 "$R/etc/init.d/cellcored"
            fi
            if [ -f "$WORK/unpack/etc/init.d/dropbear-lan-watchdog" ]; then
                cp -f "$WORK/unpack/etc/init.d/dropbear-lan-watchdog" "$R/etc/init.d/dropbear-lan-watchdog"
                chmod 0755 "$R/etc/init.d/dropbear-lan-watchdog"
            fi
            sync
            if [ -x "$R/etc/init.d/cellcored" ]; then
                "$R/etc/init.d/cellcored" enable 2>/dev/null || true
                "$R/etc/init.d/cellcored" restart 2>/dev/null || "$R/etc/init.d/cellcored" start 2>/dev/null || true
            fi
            ;;
        systemd)
            mkdir -p "$R/etc/systemd/system"
            if [ -f "$WORK/unpack/etc/systemd/system/cellcored.service" ]; then
                cp -f "$WORK/unpack/etc/systemd/system/cellcored.service" "$R/etc/systemd/system/cellcored.service"
                chmod 0644 "$R/etc/systemd/system/cellcored.service"
            fi
            sync
            if command -v systemctl >/dev/null 2>&1; then
                systemctl daemon-reload 2>/dev/null || true
                systemctl enable cellcored.service 2>/dev/null || true
                systemctl restart cellcored.service 2>/dev/null || systemctl start cellcored.service 2>/dev/null || true
            fi
            ;;
        sysvinit)
            mkdir -p "$R/etc/init.d"
            if [ -f "$WORK/unpack/etc/init.d/S99cellcored" ]; then
                cp -f "$WORK/unpack/etc/init.d/S99cellcored" "$R/etc/init.d/S99cellcored"
                chmod 0755 "$R/etc/init.d/S99cellcored"
            fi
            sync
            if [ -x "$R/etc/init.d/S99cellcored" ]; then
                "$R/etc/init.d/S99cellcored" restart 2>/dev/null || "$R/etc/init.d/S99cellcored" start 2>/dev/null || true
            fi
            ;;
    esac

    wait_for_daemon "$BEST_VER" "$INIT_KIND"

    if mkdir -p "$RESCUE_DIR" && rm -f "$RESCUE_DIR/cellcore.version" &&
        cp -f "$bundle_file" "$RESCUE_DIR/cellcore-bundle.tar.gz.tmp" &&
        mv -f "$RESCUE_DIR/cellcore-bundle.tar.gz.tmp" "$RESCUE_DIR/cellcore-bundle.tar.gz" &&
        printf '%s\n' "$BEST_VER" > "$RESCUE_DIR/cellcore.version"; then
        echo "Rescue bundle staged at /etc/cellcore-rescue/cellcore-bundle.tar.gz (${BEST_VER})."
    else
        rm -f "$RESCUE_DIR/cellcore-bundle.tar.gz.tmp"
        echo "WARNING: could not stage the rescue bundle under /etc/cellcore-rescue." >&2
    fi

    echo "Done. Open https://$(lan_ip)/"
    exit 0
}

echo "=== CellCore SDX75 installer ==="

[ "$(id -u)" -eq 0 ] || die "run as root on the modem"
if [ -z "$BUNDLE_PATH" ]; then
    validate_feed_url "$FEED_URL"
fi
for tool in sha256sum awk; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

# Decide mode: opkg (.ipk) when opkg is present and --bundle was not requested;
# standalone universal bundle (.tar.gz) when opkg is absent or --bundle is used.
USE_OPKG=0
if [ "$INSTALL_MODE" != "bundle" ] && command -v opkg >/dev/null 2>&1; then
    USE_OPKG=1
fi

if [ "$USE_OPKG" -eq 1 ]; then
    command -v usign >/dev/null 2>&1 ||
        die "usign not found: the feed signature cannot be verified, so nothing was installed (opkg install usign, or use bootstrap.sh from a computer)"
elif [ -z "$BUNDLE_PATH" ]; then
    command -v tar >/dev/null 2>&1 || die "required tool not found: tar"
    command -v usign >/dev/null 2>&1 ||
        die "usign not found: the feed signature cannot be verified, so nothing was installed (install usign or pass --bundle with CELLCORE_BUNDLE_SHA256)"
else
    command -v tar >/dev/null 2>&1 || die "required tool not found: tar"
fi

mkdir -p "$R/etc" "$CELLCORE_DIR" 2>/dev/null ||
    die "cannot write under /etc: enable a writable overlay first (bootstrap.sh), then re-run"
if ! touch "$R/etc/.cellcore_rw_test" 2>/dev/null; then
    die "root filesystem is read-only: enable a writable overlay first (bootstrap.sh), then re-run"
fi
rm -f "$R/etc/.cellcore_rw_test"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

printf '%s\n%s\n' "$PUBKEY_COMMENT" "$PUBKEY_B64" > "$WORK/key"

# Local --bundle install path (works on both OpenWrt and Yocto, zero opkg)
if [ -n "$BUNDLE_PATH" ]; then
    install_standalone_bundle "$BUNDLE_PATH" "$WORK/key"
fi

# Standalone / Yocto remote bundle install path (zero opkg/uci/uhttpd)
if [ "$USE_OPKG" -eq 0 ]; then
    echo "Downloading and verifying the feed index (standalone bundle mode)..."
    fetch "$FEED_URL/Packages" "$WORK/Packages" || die "could not download $FEED_URL/Packages"
    fetch "$FEED_URL/Packages.sig" "$WORK/Packages.sig" || die "could not download $FEED_URL/Packages.sig"
    usign -V -m "$WORK/Packages" -x "$WORK/Packages.sig" -p "$WORK/key" ||
        die "the feed index is NOT signed by the CellCore key ${PUBKEY_ID}; nothing was installed"
    echo "Feed index signature OK (key ${PUBKEY_ID})."

    awk -v pkg="$PKG" '
        function flush() { if (name == pkg && ver != "") print ver; name = ver = "" }
        /^Package:/ { flush(); name = $2 }
        /^Version:/ { ver = $2 }
        /^$/        { flush() }
        END         { flush() }
    ' "$WORK/Packages" > "$WORK/versions"
    BEST_VER=""
    while read -r ver; do
        if [ -z "$BEST_VER" ] || ver_gt "$ver" "$BEST_VER"; then
            BEST_VER="$ver"
        fi
    done < "$WORK/versions"
    [ -n "$BEST_VER" ] || die "the verified feed index has no ${PKG} entry"

    BUNDLE_FILE="cellcore-${BEST_VER}-${BUNDLE_ARCH}.tar.gz"
    echo "Downloading ${BUNDLE_FILE}..."
    fetch "$FEED_URL/$BUNDLE_FILE" "$WORK/$BUNDLE_FILE" || die "could not download $FEED_URL/$BUNDLE_FILE"
    install_standalone_bundle "$WORK/$BUNDLE_FILE" "$WORK/key" "$BEST_VER"
fi

# OpenWrt / opkg verified .ipk install path
mkdir -p "$R/etc/opkg" "$KEY_DIR" 2>/dev/null ||
    die "cannot write under /etc/opkg"
touch "$OPKG_CONF" "$CUSTOM_FEEDS"

# 1. Feed key: always (re)write it, so a file that was there before with other
#    content cannot stay in place, then read it back.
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
wait_for_daemon "$BEST_VER" "procd"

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

echo "Done. Open https://$(lan_ip)/"
