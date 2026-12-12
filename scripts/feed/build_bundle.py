#!/usr/bin/env python3
"""Build a universal standalone CellCore tarball bundle (.tar.gz).

Usage: build_bundle.py <pkg-dir> [--out DIR] [--epoch SECONDS]
                       [--arch aarch64-musl] [--init-dir DIR]
                       [--usign BIN --usign-key KEYFILE]
                       [--sig-file SIGFILE]

<pkg-dir> holds CONTROL/control and root/ (the staged on-device file tree
produced by rl_stage_package). Writes cellcore-<Version>-<arch>.tar.gz into
--out (default: current dir) in deterministic POSIX USTAR format with:
  * usr/sbin/cellcored + CLI symlinks (usr/bin/cellctl, usr/sbin/r10-modem-ctl, ...)
  * www/ (.br-only static web assets)
  * multi-init service templates:
      - etc/init.d/cellcored                  (OpenWrt procd)
      - etc/systemd/system/cellcored.service  (systemd)
      - etc/init.d/S99cellcored               (SysVinit)
  * manifest.json (schema 1: package, version, arch, binarySha256, files[], symlinks[])
  * manifest.json.sig (detached usign Ed25519 signature over manifest.json,
    included whenever --usign-key or --sig-file is given)

BusyBox `tar -xzf` and Rust `flate2` + USTAR reader decompress this archive
directly with zero opkg/ar/xz dependencies.

Python 3.8+ standard library only.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time

EXEC_DIRS = ("bin/", "sbin/", "usr/bin/", "usr/sbin/", "etc/init.d/")
TEXT_SUFFIXES = (".sh", ".nft", ".conf", ".env", ".service")
REQUIRED_FIELDS = ("Package", "Version")


def fail(msg):
    print("build_bundle: error: " + msg, file=sys.stderr)
    sys.exit(1)


def parse_control(data):
    fields = {}
    for line in data.decode("utf-8").splitlines():
        if not line or line[0] in " \t" or ":" not in line:
            continue
        key, _, value = line.partition(":")
        fields.setdefault(key.strip(), value.strip())
    for key in REQUIRED_FIELDS:
        if not fields.get(key):
            fail("CONTROL/control has no %s field" % key)
    return fields


def is_executable(rel, data):
    return (
        data.startswith(b"#!")
        or data.startswith(b"\x7fELF")
        or rel.endswith(".sh")
        or rel.startswith(EXEC_DIRS)
    )


def is_text(rel, data):
    if data.startswith(b"\x7fELF") or b"\0" in data[:8192]:
        return False
    return (
        data.startswith(b"#!")
        or rel.endswith(TEXT_SUFFIXES)
        or rel.startswith("etc/init.d/")
    )


def collect_root(base):
    """Return sorted [(rel, kind, payload, mode)] with kind in dir/file/link."""
    entries = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        rel_dir = os.path.relpath(dirpath, base).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        if rel_dir:
            entries.append((rel_dir, "dir", None, 0o755))
        for name in dirnames:
            path = os.path.join(dirpath, name)
            if os.path.islink(path):
                entries.append((rel_dir + name, "link", os.readlink(path), 0o777))
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = rel_dir + name
            if os.path.islink(path):
                entries.append((rel, "link", os.readlink(path), 0o777))
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            if is_text(rel, data):
                data = data.replace(b"\r\n", b"\n")
            mode = 0o755 if is_executable(rel, data) else 0o644
            entries.append((rel, "file", data, mode))
    entries.sort(key=lambda e: e[0])
    return entries


def ensure_parent_dirs(entries, rel):
    existing = set(e[0] for e in entries if e[1] == "dir")
    parts = rel.split("/")[:-1]
    cur = ""
    for p in parts:
        cur = cur + p + "/"
        if cur not in existing:
            entries.append((cur, "dir", None, 0o755))
            existing.add(cur)


def inject_init_templates(entries, init_dir):
    """Add systemd and SysVinit templates from init_dir if not already present."""
    if not init_dir or not os.path.isdir(init_dir):
        return
    present = set(e[0] for e in entries)
    mapping = [
        ("cellcored.service", "etc/systemd/system/cellcored.service", 0o644),
        ("S99cellcored", "etc/init.d/S99cellcored", 0o755),
    ]
    for src_name, dest_rel, mode in mapping:
        src_path = os.path.join(init_dir, src_name)
        if dest_rel in present or not os.path.isfile(src_path):
            continue
        with open(src_path, "rb") as fh:
            data = fh.read().replace(b"\r\n", b"\n")
        ensure_parent_dirs(entries, dest_rel)
        entries.append((dest_rel, "file", data, mode))
        present.add(dest_rel)
    entries.sort(key=lambda e: e[0])


def build_manifest(fields, arch, entries):
    files = []
    symlinks = []
    binary_sha = None
    for rel, kind, payload, mode in entries:
        if kind == "file":
            sha = hashlib.sha256(payload).hexdigest()
            files.append({
                "mode": "%04o" % mode,
                "path": rel,
                "sha256": sha,
                "size": len(payload),
            })
            if rel == "usr/sbin/cellcored":
                binary_sha = sha
        elif kind == "link":
            symlinks.append({
                "path": rel,
                "target": payload,
            })
    if not binary_sha:
        fail("root/usr/sbin/cellcored not found in staged package")
    manifest = {
        "arch": arch,
        "binary": "usr/sbin/cellcored",
        "binarySha256": binary_sha,
        "files": files,
        "package": fields["Package"],
        "schema": 1,
        "symlinks": symlinks,
        "version": fields["Version"],
    }
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")


def sign_manifest(manifest_bytes, usign_bin, key_path):
    with tempfile.TemporaryDirectory() as tmp:
        m_path = os.path.join(tmp, "manifest.json")
        s_path = os.path.join(tmp, "manifest.json.sig")
        with open(m_path, "wb") as fh:
            fh.write(manifest_bytes)
        res = subprocess.run(
            [usign_bin, "-S", "-m", m_path, "-s", key_path, "-x", s_path],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            fail("usign signing failed: %s" % (res.stderr.strip() or res.stdout.strip()))
        with open(s_path, "rb") as fh:
            return fh.read()


def pack_ustar_gz(entries, epoch):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for rel, kind, payload, mode in entries:
            info = tarfile.TarInfo(rel)
            info.mode = mode
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = epoch
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "link":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                tar.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def main():
    ap = argparse.ArgumentParser(description="Build a universal CellCore standalone .tar.gz bundle")
    ap.add_argument("pkg_dir", help="staged package directory containing CONTROL/ and root/")
    ap.add_argument("--out", default=".", help="output directory")
    ap.add_argument("--epoch", type=int, default=None, help="deterministic mtime (defaults to SOURCE_DATE_EPOCH)")
    ap.add_argument("--arch", default="aarch64-musl", help="bundle architecture label (default: aarch64-musl)")
    ap.add_argument("--init-dir", default=None, help="directory containing cellcored.service and S99cellcored")
    ap.add_argument("--usign", default=None, help="path to usign binary for signing manifest.json")
    ap.add_argument("--usign-key", default=None, help="path to usign secret key for signing manifest.json")
    ap.add_argument("--sig-file", default=None, help="pre-computed manifest.json.sig to embed")
    args = ap.parse_args()

    control_path = os.path.join(args.pkg_dir, "CONTROL", "control")
    root_dir = os.path.join(args.pkg_dir, "root")
    if not os.path.isfile(control_path):
        fail("%s not found" % control_path)
    if not os.path.isdir(root_dir):
        fail("%s not found" % root_dir)
    if args.usign_key and args.sig_file:
        fail("--usign-key and --sig-file are mutually exclusive")

    epoch = args.epoch
    if epoch is None:
        epoch = int(os.environ.get("SOURCE_DATE_EPOCH") or time.time())

    with open(control_path, "rb") as fh:
        fields = parse_control(fh.read())

    entries = collect_root(root_dir)
    if not any(e[1] != "dir" for e in entries):
        fail("root/ is empty")

    init_dir = args.init_dir
    if init_dir is None:
        default_init = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "packaging", "init"))
        if os.path.isdir(default_init):
            init_dir = default_init
    inject_init_templates(entries, init_dir)

    manifest_bytes = build_manifest(fields, args.arch, entries)
    sig_bytes = None
    if args.usign_key:
        usign_bin = args.usign or "usign"
        sig_bytes = sign_manifest(manifest_bytes, usign_bin, args.usign_key)
    elif args.sig_file:
        with open(args.sig_file, "rb") as fh:
            sig_bytes = fh.read()

    # Place manifest.json (and manifest.json.sig) first for fast verification before unpacking.
    archive_entries = [("manifest.json", "file", manifest_bytes, 0o644)]
    if sig_bytes is not None:
        archive_entries.append(("manifest.json.sig", "file", sig_bytes, 0o644))
    archive_entries.extend(entries)

    bundle = pack_ustar_gz(archive_entries, epoch)
    name = "cellcore-%s-%s.tar.gz" % (fields["Version"], args.arch)
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, name)
    with open(path, "wb") as fh:
        fh.write(bundle)

    file_count = sum(1 for e in entries if e[1] != "dir")
    print(name)
    print("  files:  %d" % file_count)
    print("  size:   %d" % len(bundle))
    print("  sha256: %s" % hashlib.sha256(bundle).hexdigest())
    print("  signed: %s" % ("yes" if sig_bytes is not None else "no"))


if __name__ == "__main__":
    main()
