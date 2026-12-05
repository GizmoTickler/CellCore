#!/usr/bin/env python3
"""Offline tests for scripts/feed/build_ipk.py and build_feed.py.

Builds a small synthetic package twice, checks that the two .ipk files are
byte-identical and well-formed, then updates a scratch feed with it. Standard
library only; nothing outside a temp directory is written.
"""

import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FEED_TOOLS = os.path.join(HERE, "..", "feed")
BUILD_IPK = os.path.join(FEED_TOOLS, "build_ipk.py")
BUILD_FEED = os.path.join(FEED_TOOLS, "build_feed.py")


def run(*args, env=None):
    full_env = dict(os.environ)
    full_env.update(env or {})
    return subprocess.run([sys.executable, "-I", *args], capture_output=True, text=True, env=full_env)


def make_pkg(base, version="1.2.3-1"):
    os.makedirs(os.path.join(base, "CONTROL"))
    os.makedirs(os.path.join(base, "root", "usr", "sbin"))
    os.makedirs(os.path.join(base, "root", "usr", "bin"))
    os.makedirs(os.path.join(base, "root", "etc", "init.d"))
    os.makedirs(os.path.join(base, "root", "www"))
    with open(os.path.join(base, "CONTROL", "control"), "w") as fh:
        fh.write("Package: demo-pkg\nVersion: %s\nArchitecture: sdxpinn\nDescription: demo\n" % version)
    with open(os.path.join(base, "CONTROL", "postinst"), "wb") as fh:
        fh.write(b"#!/bin/sh\r\nexit 0\r\n")
    with open(os.path.join(base, "root", "usr", "sbin", "demod"), "wb") as fh:
        fh.write(b"\x7fELF" + b"\0" * 64)
    os.symlink("../sbin/demod", os.path.join(base, "root", "usr", "bin", "democtl"))
    with open(os.path.join(base, "root", "etc", "init.d", "demod"), "wb") as fh:
        fh.write(b"#!/bin/sh /etc/rc.common\r\nSTART=95\r\n")
    with open(os.path.join(base, "root", "www", "app.js"), "wb") as fh:
        fh.write(b"console.log('x')\r\n")


def members(ipk_path):
    """{inner name: TarInfo} and raw bytes for control.tar.gz / data.tar.gz."""
    with open(ipk_path, "rb") as fh:
        outer = tarfile.open(fileobj=io.BytesIO(gzip.decompress(fh.read())))
    out = {}
    for part in ("control.tar.gz", "data.tar.gz"):
        raw = outer.extractfile(part).read()
        inner = tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw)))
        out[part] = (dict((m.name, m) for m in inner.getmembers()), inner)
    return outer.getnames(), out


class FeedTools(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.pkg = os.path.join(self.dir, "pkg")
        make_pkg(self.pkg)

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, out, epoch="1700000000"):
        res = run(BUILD_IPK, self.pkg, "--out", out, env={"SOURCE_DATE_EPOCH": epoch})
        self.assertEqual(res.returncode, 0, res.stderr)
        return os.path.join(out, "demo-pkg_1.2.3-1_sdxpinn.ipk")

    def test_ipk_is_reproducible_and_well_formed(self):
        a = self.build(os.path.join(self.dir, "a"))
        b = self.build(os.path.join(self.dir, "b"))
        with open(a, "rb") as fa, open(b, "rb") as fb:
            self.assertEqual(fa.read(), fb.read(), "same input and SOURCE_DATE_EPOCH must give the same bytes")

        names, parts = members(a)
        self.assertEqual(names, ["debian-binary", "control.tar.gz", "data.tar.gz"])
        control, control_tar = parts["control.tar.gz"]
        data, data_tar = parts["data.tar.gz"]

        self.assertEqual(control["./postinst"].mode, 0o755)
        self.assertEqual(control["./control"].mode, 0o644)
        self.assertNotIn(b"\r", control_tar.extractfile("./postinst").read(), "CRLF stripped from scripts")

        self.assertEqual(data["./usr/sbin/demod"].mode, 0o755)
        self.assertEqual(data["./etc/init.d/demod"].mode, 0o755)
        self.assertEqual(data["./www/app.js"].mode, 0o644)
        self.assertTrue(data["./usr/bin/democtl"].issym())
        self.assertEqual(data["./usr/bin/democtl"].linkname, "../sbin/demod")
        self.assertNotIn(b"\r", data_tar.extractfile("./etc/init.d/demod").read())
        self.assertIn(b"\r\n", data_tar.extractfile("./www/app.js").read(), "web assets are left byte-for-byte")
        for info in list(control.values()) + list(data.values()):
            self.assertEqual((info.uid, info.gid, info.uname, info.mtime), (0, 0, "root", 1700000000), info.name)

    def test_ipk_requires_control_fields(self):
        with open(os.path.join(self.pkg, "CONTROL", "control"), "w") as fh:
            fh.write("Package: demo-pkg\nArchitecture: sdxpinn\n")
        res = run(BUILD_IPK, self.pkg, "--out", os.path.join(self.dir, "o"))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Version", res.stderr)

    def test_feed_update_replaces_the_stanza_and_the_old_ipk(self):
        ipk = self.build(os.path.join(self.dir, "out"))
        feed = os.path.join(self.dir, "feed")
        os.makedirs(feed)
        # The previous release, as a real ipk: superseded files are found by
        # the Package field of their control file, not by their name.
        old_pkg = os.path.join(self.dir, "old-pkg")
        make_pkg(old_pkg, "1.0.0-1")
        res = run(BUILD_IPK, old_pkg, "--out", feed, env={"SOURCE_DATE_EPOCH": "1600000000"})
        self.assertEqual(res.returncode, 0, res.stderr)
        other = (b"Package: other\nVersion: 9\nSHA256sum: " + b"1" * 64 +
                 b"\nFilename: other_9_all.ipk\nDescription: stays\n")
        missing = b"Package: gone\nVersion: 1.0\nFilename: gone_1.0_all.ipk\nDescription: file is absent\n"
        old = (b"Package: demo-pkg\nVersion: 1.0.0-1\nSection: net\nSHA256sum: " + b"0" * 64 +
               b"\nFilename: demo-pkg_1.0.0-1_sdxpinn.ipk\nDescription: old\n")
        with open(os.path.join(feed, "other_9_all.ipk"), "wb") as fh:
            fh.write(b"other")
        with open(os.path.join(feed, "Packages"), "wb") as fh:
            fh.write(other + b"\n\n\n" + missing + b"\n\n\n" + old)

        res = run(BUILD_FEED, "--prune-missing", feed, ipk)
        self.assertEqual(res.returncode, 0, res.stderr)

        with open(os.path.join(feed, "Packages"), "rb") as fh:
            index = fh.read()
        with open(ipk, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest().encode()
        self.assertIn(other, index, "untouched stanzas stay byte-for-byte")
        self.assertNotIn(b"Package: gone", index, "--prune-missing drops stanzas whose ipk is absent")
        self.assertEqual(index.count(b"Package: demo-pkg"), 1)
        self.assertIn(b"Version: 1.2.3-1", index)
        self.assertIn(b"SHA256sum: " + sha, index)
        self.assertIn(b"Filename: demo-pkg_1.2.3-1_sdxpinn.ipk", index)
        self.assertIn(b"Section: net", index, "Section is carried over from the replaced stanza")
        self.assertTrue(os.path.exists(os.path.join(feed, "demo-pkg_1.2.3-1_sdxpinn.ipk")))
        self.assertFalse(os.path.exists(os.path.join(feed, "demo-pkg_1.0.0-1_sdxpinn.ipk")), "superseded ipk removed")
        with open(os.path.join(feed, "Packages.gz"), "rb") as fh:
            self.assertEqual(gzip.decompress(fh.read()), index)
        self.assertFalse(os.path.exists(os.path.join(feed, "Packages.sig")), "signing is a separate step")

    def test_feed_update_refuses_unsafe_ipk_names(self):
        feed = os.path.join(self.dir, "feed")
        os.makedirs(feed)
        open(os.path.join(feed, "Packages"), "wb").close()
        bad = os.path.join(self.dir, "-rf.ipk")
        open(bad, "wb").close()
        res = run(BUILD_FEED, feed, bad)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unsafe ipk filename", res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
