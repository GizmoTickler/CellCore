#!/usr/bin/env python3
"""Offline tests for scripts/feed/build_ipk.py and build_feed.py.

Builds a small synthetic package twice, checks that the two .ipk files are
byte-identical and well-formed, then updates a scratch feed with it. Standard
library only; nothing outside a temp directory is written.
"""

import gzip
import hashlib
import io
import json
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
BUILD_BUNDLE = os.path.join(FEED_TOOLS, "build_bundle.py")
USIGN_X64 = os.path.join(FEED_TOOLS, "usign_x64")
INIT_DIR = os.path.normpath(os.path.join(HERE, "..", "..", "packaging", "init"))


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

    def _release(self, feed, version, epoch):
        pkg = os.path.join(self.dir, "pkg-%s-%s" % (version, epoch))
        make_pkg(pkg, version)
        out = os.path.join(self.dir, "out-%s-%s" % (version, epoch))
        res = run(BUILD_IPK, pkg, "--out", out, env={"SOURCE_DATE_EPOCH": epoch})
        self.assertEqual(res.returncode, 0, res.stderr)
        ipk = os.path.join(out, "demo-pkg_%s_sdxpinn.ipk" % version)
        res = run(BUILD_FEED, "--prune-missing", "--keep-previous", "demo-pkg", feed, ipk)
        self.assertEqual(res.returncode, 0, res.stderr)
        with open(os.path.join(feed, "Packages"), "rb") as fh:
            index = fh.read().decode()
        versions = [l.split(": ", 1)[1] for l in index.splitlines() if l.startswith("Version: ")]
        return index, versions, res.stdout

    def test_feed_keeps_exactly_the_previous_version_for_rollback(self):
        feed = os.path.join(self.dir, "feed")
        os.makedirs(feed)
        other = "Package: other\nVersion: 9\nFilename: other_9_all.ipk\nDescription: stays\n"
        with open(os.path.join(feed, "other_9_all.ipk"), "wb") as fh:
            fh.write(b"other")
        with open(os.path.join(feed, "Packages"), "w") as fh:
            fh.write(other)
        files = lambda: sorted(f for f in os.listdir(feed) if f.startswith("demo-pkg_"))

        _, versions, _ = self._release(feed, "2.1.1-1", "1600000000")
        self.assertEqual(versions, ["9", "2.1.1-1"])
        index, versions, out = self._release(feed, "3.0.0-1", "1700000000")
        self.assertEqual(versions, ["9", "3.0.0-1", "2.1.1-1"], "new first, N-1 kept after it")
        self.assertIn("kept previous `demo-pkg` 2.1.1-1", out)
        self.assertEqual(files(), ["demo-pkg_2.1.1-1_sdxpinn.ipk", "demo-pkg_3.0.0-1_sdxpinn.ipk"])
        self.assertIn(other, index, "other stanzas untouched")
        # every Filename in the index has its ipk, with the recorded hash
        for stanza in index.split("\n\n"):
            fn = [l[10:] for l in stanza.splitlines() if l.startswith("Filename: ")]
            sha = [l[11:] for l in stanza.splitlines() if l.startswith("SHA256sum: ")]
            if fn and sha:
                with open(os.path.join(feed, fn[0]), "rb") as fh:
                    self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), sha[0], fn[0])

        # a rebuild of the same version keeps the same N-1
        _, versions, _ = self._release(feed, "3.0.0-1", "1700000001")
        self.assertEqual(versions, ["9", "3.0.0-1", "2.1.1-1"])
        # the next release drops N-2: only the current and previous remain
        _, versions, _ = self._release(feed, "3.0.1-1", "1800000000")
        self.assertEqual(versions, ["9", "3.0.1-1", "3.0.0-1"])
        self.assertEqual(files(), ["demo-pkg_3.0.0-1_sdxpinn.ipk", "demo-pkg_3.0.1-1_sdxpinn.ipk"])
        with open(os.path.join(feed, "Packages.gz"), "rb") as fh, open(os.path.join(feed, "Packages"), "rb") as fi:
            self.assertEqual(gzip.decompress(fh.read()), fi.read())

    def test_previous_version_is_not_kept_without_its_ipk_or_the_flag(self):
        feed = os.path.join(self.dir, "feed")
        os.makedirs(feed)
        with open(os.path.join(feed, "Packages"), "w") as fh:
            fh.write("Package: demo-pkg\nVersion: 1.0.0-1\nFilename: demo-pkg_1.0.0-1_sdxpinn.ipk\nDescription: x\n")
        ipk = self.build(os.path.join(self.dir, "out"))
        res = run(BUILD_FEED, "--keep-previous", "demo-pkg", feed, ipk)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("not in the feed", res.stderr)
        with open(os.path.join(feed, "Packages")) as fh:
            self.assertEqual(fh.read().count("Package: demo-pkg"), 1)

    def test_version_comparison_matches_opkg(self):
        sys.path.insert(0, FEED_TOOLS)
        try:
            import build_feed  # noqa: E402
        finally:
            sys.path.pop(0)
        cmp = build_feed.compare_versions
        self.assertGreater(cmp("3.0.0-1", "2.1.1-1"), 0)
        self.assertGreater(cmp("2.10.0-1", "2.9.9-1"), 0)
        self.assertGreater(cmp("3.0.0-2", "3.0.0-1"), 0)
        self.assertLess(cmp("3.0.0~rc1-1", "3.0.0-1"), 0)
        self.assertGreater(cmp("1:1.0-1", "9.9-1"), 0)
        self.assertEqual(cmp("1.0-1", "1.0-1"), 0)

    def test_feed_update_refuses_unsafe_ipk_names(self):
        feed = os.path.join(self.dir, "feed")
        os.makedirs(feed)
        open(os.path.join(feed, "Packages"), "wb").close()
        bad = os.path.join(self.dir, "-rf.ipk")
        open(bad, "wb").close()
        res = run(BUILD_FEED, feed, bad)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unsafe ipk filename", res.stderr)

    def _make_cellcore_pkg(self, base, version="4.2.0-1"):
        os.makedirs(os.path.join(base, "CONTROL"))
        os.makedirs(os.path.join(base, "root", "usr", "sbin"))
        os.makedirs(os.path.join(base, "root", "usr", "bin"))
        os.makedirs(os.path.join(base, "root", "etc", "init.d"))
        os.makedirs(os.path.join(base, "root", "www"))
        with open(os.path.join(base, "CONTROL", "control"), "w") as fh:
            fh.write("Package: sdxpinn-cellcore\nVersion: %s\nArchitecture: sdxpinn\nDescription: CellCore\n" % version)
        with open(os.path.join(base, "root", "usr", "sbin", "cellcored"), "wb") as fh:
            fh.write(b"\x7fELF" + version.encode() + b"\0" * 32)
        os.symlink("../sbin/cellcored", os.path.join(base, "root", "usr", "bin", "cellctl"))
        os.symlink("cellcored", os.path.join(base, "root", "usr", "sbin", "r10-modem-ctl"))
        with open(os.path.join(base, "root", "etc", "init.d", "cellcored"), "wb") as fh:
            fh.write(b"#!/bin/sh /etc/rc.common\r\nSTART=95\r\n")
        with open(os.path.join(base, "root", "www", "login.html"), "wb") as fh:
            fh.write(b"<html>CellCore</html>\n")

    def test_universal_bundle_is_reproducible_signed_and_contains_multi_init(self):
        pkg = os.path.join(self.dir, "cc-pkg")
        self._make_cellcore_pkg(pkg, "4.2.0-1")

        # Generate an ephemeral usign keypair if usign_x64 is runnable on this host.
        key_sec = os.path.join(self.dir, "test.sec")
        key_pub = os.path.join(self.dir, "test.pub")
        sign_args = []
        can_sign = os.path.isfile(USIGN_X64) and os.access(USIGN_X64, os.X_OK)
        if can_sign:
            kg = subprocess.run([USIGN_X64, "-G", "-s", key_sec, "-p", key_pub], capture_output=True, text=True)
            if kg.returncode == 0:
                sign_args = ["--usign", USIGN_X64, "--usign-key", key_sec]
            else:
                can_sign = False

        out_a = os.path.join(self.dir, "bundle-a")
        out_b = os.path.join(self.dir, "bundle-b")
        for out_dir in (out_a, out_b):
            res = run(
                BUILD_BUNDLE, pkg, "--out", out_dir, "--init-dir", INIT_DIR,
                *sign_args, env={"SOURCE_DATE_EPOCH": "1700000000"},
            )
            self.assertEqual(res.returncode, 0, res.stderr)

        ba = os.path.join(out_a, "cellcore-4.2.0-1-aarch64-musl.tar.gz")
        bb = os.path.join(out_b, "cellcore-4.2.0-1-aarch64-musl.tar.gz")
        with open(ba, "rb") as fa, open(bb, "rb") as fb:
            self.assertEqual(fa.read(), fb.read(), "bundle must be byte-identical for identical inputs")

        with tarfile.open(ba, "r:gz") as tar:
            names = tar.getnames()
            self.assertIn("manifest.json", names)
            self.assertIn("usr/sbin/cellcored", names)
            self.assertIn("usr/bin/cellctl", names)
            self.assertIn("usr/sbin/r10-modem-ctl", names)
            self.assertIn("etc/init.d/cellcored", names)
            self.assertIn("etc/systemd/system/cellcored.service", names)
            self.assertIn("etc/init.d/S99cellcored", names)
            self.assertIn("www/login.html", names)

            manifest_bytes = tar.extractfile("manifest.json").read()
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            self.assertEqual(manifest["schema"], 1)
            self.assertEqual(manifest["version"], "4.2.0-1")
            self.assertEqual(manifest["arch"], "aarch64-musl")
            bin_bytes = tar.extractfile("usr/sbin/cellcored").read()
            self.assertEqual(manifest["binarySha256"], hashlib.sha256(bin_bytes).hexdigest())
            self.assertNotIn(b"\r", tar.extractfile("etc/init.d/cellcored").read())

            if can_sign:
                self.assertIn("manifest.json.sig", names)
                sig_bytes = tar.extractfile("manifest.json.sig").read()
                m_file = os.path.join(self.dir, "m.json")
                s_file = os.path.join(self.dir, "m.json.sig")
                with open(m_file, "wb") as fh:
                    fh.write(manifest_bytes)
                with open(s_file, "wb") as fh:
                    fh.write(sig_bytes)
                vr = subprocess.run([USIGN_X64, "-V", "-m", m_file, "-x", s_file, "-p", key_pub], capture_output=True, text=True)
                self.assertEqual(vr.returncode, 0, vr.stderr)

        # Stage into a feed with build_feed.py --bundle and verify N-1 retention.
        feed = os.path.join(self.dir, "bundle-feed")
        os.makedirs(feed)
        with open(os.path.join(feed, "Packages"), "w") as fh:
            fh.write("")
        res = run(BUILD_FEED, "--bundle", ba, feed)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(os.path.isfile(os.path.join(feed, "cellcore-4.2.0-1-aarch64-musl.tar.gz")))

    def _build_cellcore_artifacts(self, version, epoch):
        pkg = os.path.join(self.dir, "cc-pkg-%s-%s" % (version, epoch))
        self._make_cellcore_pkg(pkg, version)
        out = os.path.join(self.dir, "cc-out-%s-%s" % (version, epoch))
        res_ipk = run(BUILD_IPK, pkg, "--out", out, env={"SOURCE_DATE_EPOCH": epoch})
        self.assertEqual(res_ipk.returncode, 0, res_ipk.stderr)
        res_b = run(BUILD_BUNDLE, pkg, "--out", out, "--init-dir", INIT_DIR, env={"SOURCE_DATE_EPOCH": epoch})
        self.assertEqual(res_b.returncode, 0, res_b.stderr)
        ipk = os.path.join(out, "sdxpinn-cellcore_%s_sdxpinn.ipk" % version)
        bundle = os.path.join(out, "cellcore-%s-aarch64-musl.tar.gz" % version)
        return ipk, bundle

    def test_bundle_n_minus_1_retention_combined_and_standalone(self):
        # Mode 1: Combined invocation (ipk + --bundle together, as release.sh does).
        feed1 = os.path.join(self.dir, "feed-combined")
        os.makedirs(feed1)
        with open(os.path.join(feed1, "Packages"), "w") as fh:
            fh.write("")
        bundles1 = lambda: sorted(f for f in os.listdir(feed1) if f.endswith(".tar.gz"))

        ipk1, b1 = self._build_cellcore_artifacts("4.1.0-1", "1700000100")
        ipk2, b2 = self._build_cellcore_artifacts("4.1.1-1", "1700000200")
        ipk3, b3 = self._build_cellcore_artifacts("4.2.0-1", "1700000300")

        for ipk, b in [(ipk1, b1), (ipk2, b2)]:
            res = run(BUILD_FEED, "--prune-missing", "--keep-previous", "sdxpinn-cellcore", "--bundle", b, feed1, ipk)
            self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(
            bundles1(),
            ["cellcore-4.1.0-1-aarch64-musl.tar.gz", "cellcore-4.1.1-1-aarch64-musl.tar.gz"],
        )
        # Publishing N=4.2.0-1 retains N and N-1 (4.1.1-1) and prunes N-2 (4.1.0-1).
        res = run(BUILD_FEED, "--prune-missing", "--keep-previous", "sdxpinn-cellcore", "--bundle", b3, feed1, ipk3)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(
            bundles1(),
            ["cellcore-4.1.1-1-aarch64-musl.tar.gz", "cellcore-4.2.0-1-aarch64-musl.tar.gz"],
        )

        # Mode 2: Two-step / standalone --bundle invocation (no ipk argument in second call).
        feed2 = os.path.join(self.dir, "feed-standalone")
        os.makedirs(feed2)
        with open(os.path.join(feed2, "Packages"), "w") as fh:
            fh.write("")
        bundles2 = lambda: sorted(f for f in os.listdir(feed2) if f.endswith(".tar.gz"))

        for ipk, b in [(ipk1, b1), (ipk2, b2)]:
            r_ipk = run(BUILD_FEED, "--prune-missing", "--keep-previous", "sdxpinn-cellcore", feed2, ipk)
            self.assertEqual(r_ipk.returncode, 0, r_ipk.stderr)
            r_b = run(BUILD_FEED, "--keep-previous", "sdxpinn-cellcore", "--bundle", b, feed2)
            self.assertEqual(r_b.returncode, 0, r_b.stderr)
        self.assertEqual(
            bundles2(),
            ["cellcore-4.1.0-1-aarch64-musl.tar.gz", "cellcore-4.1.1-1-aarch64-musl.tar.gz"],
        )
        r_ipk3 = run(BUILD_FEED, "--prune-missing", "--keep-previous", "sdxpinn-cellcore", feed2, ipk3)
        self.assertEqual(r_ipk3.returncode, 0, r_ipk3.stderr)
        r_b3 = run(BUILD_FEED, "--keep-previous", "sdxpinn-cellcore", "--bundle", b3, feed2)
        self.assertEqual(r_b3.returncode, 0, r_b3.stderr)
        self.assertEqual(
            bundles2(),
            ["cellcore-4.1.1-1-aarch64-musl.tar.gz", "cellcore-4.2.0-1-aarch64-musl.tar.gz"],
        )


if __name__ == "__main__":
    unittest.main(verbosity=1)
