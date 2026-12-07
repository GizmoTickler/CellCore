# CellCore Signed Feed (`feed/`) Provenance & Security Notes

This directory hosts the `usign`-signed `opkg` package feed (`CellCore-repo`) for Quectel RM55x / SDX75 (`sdxpinn` / `aarch64_cortex-a53`) gateways.

## Feed Signing Key

- **Public key file:** `feed/usign.pub`
- **Key ID:** `14647e6bee9674ba`
- **Public key:** `RWQUZH5r7pZ0ulLC3JfaotxtUoYnUmTrN5IzN8RmZXI1xGURn1z+EKfl`

Verify the feed index and any package before installation:

```sh
usign -V -m feed/Packages -x feed/Packages.sig -p feed/usign.pub
sha256sum feed/<package>.ipk
```

The daemon and the installers do not rely on the device's opkg key directory for CellCore
packages. The key above is compiled into `cellcored` (`FEED_KEY_ID` / `FEED_PUBKEY_B64` in
`crates/cellcored/src/ota.rs`) and embedded in `install.sh` and `bootstrap.sh`; an index signed by
any other key is refused even when that key is present in `/etc/opkg/keys`. A Rust unit test
(`ota::tests`, run in CI) verifies the committed `feed/Packages.sig` against the pinned key with
`ed25519-dalek`, independently of any `usign` binary.

---

## Signing Tool: `scripts/feed/usign_x64`

`scripts/release.sh`, `bootstrap.sh` and `scripts/flash-modem.sh` use the system `usign` when one
is on `PATH`. Only when none is installed, on x86-64 Linux, do they fall back to the checked-in
binary, after comparing it with the hash below.

| Field | Value |
| --- | --- |
| File | `scripts/feed/usign_x64` |
| Size | 184,960 bytes |
| SHA-256 | `961aacc9dc143c3e14bd04732e7917ff2801c2b705131ba9416c38e1022bf169` |
| Type | ELF 64-bit x86-64 PIE, dynamically linked against glibc only (`libc.so.6`), not stripped, with DWARF debug info |
| GNU build ID | `14f9a4d4accb91f6287073c37c9b7233f31abe75` |
| Compiler (from `.comment` / DWARF) | `GCC: (Ubuntu 13.2.0-23ubuntu4) 13.2.0`, `-g3 -O2 -std=gnu99` |
| Source files (from DWARF) | `main.c`, `base64.c`, `edsign.c`, `ed25519.c`, `f25519.c`, `fprime.c`, `sha512.c` — the file set of OpenWrt `usign` |
| Build directory (from DWARF) | `/home/iamromulan/Documents/git-usign/usign/build` |
| In this repository since | commit `639181b` (CellCore v1.0.0) |

**What is and is not known.** The debug information shows a build of the OpenWrt `usign` sources
made on an Ubuntu 24.04 toolchain by the maintainer of the SDXPINN package feed this project's feed
format comes from. The source commit it was built from is not recorded anywhere, so the binary
cannot be reproduced bit for bit, and the hash above only detects a change to the file; it says
nothing about its origin. Treat it as a convenience for verification. For **signing**, which hands
the private feed key to the tool, prefer a `usign` you built or installed yourself.

**Getting a `usign` you can account for:**

```sh
# From the OpenWrt source. The default build (USE_LIBUBOX unset) needs only cmake
# and a C compiler and compiles the same seven files the checked-in binary has.
git clone https://git.openwrt.org/project/usign.git
cd usign && git log -1 --format=%H          # record this commit in the release notes
cmake -B build . && cmake --build build
sudo install -m 0755 build/usign /usr/local/bin/usign
```

With `usign` on `PATH`, the checked-in binary is never executed.

**Checking the checked-in binary without trusting it** (read-only, no key involved):

```sh
sha256sum scripts/feed/usign_x64             # must print the SHA-256 above
readelf -n scripts/feed/usign_x64 | grep 'Build ID'
readelf -d scripts/feed/usign_x64 | grep NEEDED          # libc.so.6 only
readelf --debug-dump=info scripts/feed/usign_x64 | grep -E 'DW_AT_(name|comp_dir).*usign'
```

**Checking that two `usign` builds agree** (throwaway key, never the feed key):

```sh
A=/usr/local/bin/usign; B=scripts/feed/usign_x64; T=$(mktemp -d)
$A -G -s $T/sec -p $T/pub && echo test > $T/msg
$A -S -m $T/msg -s $T/sec -x $T/sig.a && $B -V -m $T/msg -x $T/sig.a -p $T/pub
$B -S -m $T/msg -s $T/sec -x $T/sig.b && $A -V -m $T/msg -x $T/sig.b -p $T/pub
cmp $T/sig.a $T/sig.b        # Ed25519 signatures are deterministic: the files are identical
$A -V -m feed/Packages -x feed/Packages.sig -p feed/usign.pub
rm -rf $T
```

---

## Pinned Upstream Binary: `cloudflared`

`cloudflared` is not in this feed. The daemon downloads one fixed release from GitHub and accepts
it only when its SHA-256 equals a value compiled into `cellcored`
(`PINNED_VERSION` / `PINNED_SHA256` in `crates/cellcored/src/vpn/cloudflared.rs`):

| Field | Value |
| --- | --- |
| Version | `2026.12.0` |
| URL | `https://github.com/cloudflare/cloudflared/releases/download/2026.12.0/cloudflared-linux-arm64` |
| Size | 37,846,263 bytes |
| SHA-256 | `113022beb797eb4bb1fa4a32f451aac7ea013dbfad1a55ee22b59c424bf2d373` |

The hash was taken from the asset digest GitHub publishes for that release and confirmed by
downloading the asset and hashing it. To move the pin, repeat both steps for the new release and
change the two constants and this table in one commit.

---

## Bundled Third-Party Packages

The two packages below were added as prebuilt archives. Their SHA-256 values are those of the
committed files; neither archive has been rebuilt from source or compared with an upstream-published
hash, so the feed signature vouches only for "this is the file the CellCore maintainer put in the
feed". The daemon installs them by downloading the exact file named in the signature-verified index
and checking its SHA-256 before `opkg install` (`crates/cellcored/src/vpn/pkg.rs`).

None of the third-party `.ipk` archives below are installed automatically by `sdxpinn-cellcore`. They are optional packages kept in the signed feed only for operators who explicitly opt in.

### 1. `tailscale-tiny` (v1.104.7) — **Optional**

| Field | Value |
| --- | --- |
| Filename | `tailscale-tiny_1.104.7_aarch64_cortex-a53.ipk` |
| Architecture | `aarch64_cortex-a53` |
| Size | 7,687,602 bytes |
| SHA-256 | `8b513f2395c60e104063d115468645cab2cf2ef83afe1248f6e84e66cf3ebd70` |
| MD5 | `ca8f5a9664c8f06020090c5d8e8d498a` |
| Upstream / Origin | `feeds/packages/net/tailscale` (`tiny-tailscale` stripped combined static binary with 25 features kept, packaged by Cameron Thompson `iamromulan@github`) |
| License | BSD-3-Clause |
| Depends | `ca-bundle`, `kmod-tun` |

**Notes:**
- Installed only when explicitly requested by the operator (via the Network › Tailscale UI or `opkg install tailscale-tiny`).
- Ships `/usr/sbin/tailscaled`, `/usr/bin/tailscale`, `/etc/init.d/tailscale`, `/etc/config/tailscale`, and `/lib/upgrade/keep.d/tailscaled`.

### 2. `wgcf` (v2.3.1) — **Optional**

| Field | Value |
| --- | --- |
| Filename | `wgcf_2.3.1_aarch64_generic.ipk` |
| Architecture | `aarch64_generic` |
| Size | 5,187,850 bytes |
| SHA-256 | `4d519459b278a1d5e1f0262c678b585ce776fb1e87d7e95929486c7724653a67` |
| MD5 | `9b6255f130699886d9dc60aefca28001` |
| Upstream / Origin | `https://github.com/ViRb3/wgcf/releases` (v2.3.1, unofficial Cloudflare WARP CLI, packaged as `/usr/bin/wgcf`) |
| License | MIT |
| Depends | `libc` |

**Notes:**
- Installed only when explicitly requested by the operator (via the Network › WARP UI or `opkg install wgcf`).

---

## Removed Packages

### `ookla-speedtest` (v1.2.0) — **Removed from feed & repo history**

- Former filename: `ookla-speedtest_1.2.0_aarch64_cortex-a53.ipk` (1,075,696 bytes, SHA-256 `ebe16686e6cf4e0753679d0bbb6e7010e37df61d58690a22c0f421002dfdda82`).
- Reason for removal: Proprietary Ookla EULA binary statically linked against outdated mbed TLS 3.1.0. CellCore ships a built-in Rust speed test engine that measures against Cloudflare or M-Lab (NDT7), and `cellctl speedtest` runs that engine; nothing runs `/usr/bin/speedtest`. Ookla is not used: the official CLI's EULA forbids use on a router or modem, and Ookla's terms of use rule out third-party clients (the 3.1.0 native Ookla engine was removed in 3.1.1).

### `kmod-wireguard` (v1) — **Removed in v1.8.0**

- Former filename: `kmod-wireguard_1_sdxpinn.ipk` (789 bytes, SHA-256 `fc2f24bfdaf9245ca2809d7a2b20a4bc9a789ab08a835ea54ed84fabfaafd1ac`).
- Reason for removal: Broken placeholder stub that depended on the obsolete `sdxpinn-patch` package and only created an empty `/tmp/kmod-wireguard.reg` marker. WireGuard is compiled directly into the SDX75 kernel, so no stub kernel-module IPK is needed.
