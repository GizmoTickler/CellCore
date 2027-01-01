#!/usr/bin/env bash
# Validate CellCore 7.0 release evidence manifests and offline artifact bundles.
# Usage:
#   bash scripts/tests/test-v7-release.sh --self-test
#   bash scripts/tests/test-v7-release.sh MANIFEST.json
#   bash scripts/tests/test-v7-release.sh --verify-files DIR
set -euo pipefail

usage() {
  echo "usage: $0 [--self-test | --verify-files DIR | MANIFEST.json]" >&2
  exit 2
}

[ "$#" -ge 1 ] || usage

mode=""
target=""
case "$1" in
  --self-test)
    [ "$#" -eq 1 ] || usage
    mode="self-test"
    ;;
  --verify-files)
    [ "$#" -eq 2 ] || usage
    mode="verify-files"
    target="$2"
    ;;
  -h|--help)
    usage
    ;;
  -*)
    usage
    ;;
  *)
    [ "$#" -eq 1 ] || usage
    mode="manifest"
    target="$1"
    ;;
esac

python3 - "$mode" "$target" <<'PY'
import copy
import hashlib
import json
import os
import re
import shutil
import tempfile
import sys

MAX_MANIFEST_BYTES = 65536
MAX_DAEMON_BYTES = 12582912
MAX_WEB_BYTES = 655360
MAX_STEADY_ANON_KIB = 6144

SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
V7_VERSION_RE = re.compile(r"^7\.0\.0-([1-9][0-9]*)$")
PKG_VERSION_RE = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)-([1-9][0-9]*)$")

SECRET_OR_ID_RE = re.compile(
    r"(qmt_[0-9a-f]{16}_[0-9a-f]{64}|BEGIN [A-Z ]*PRIVATE KEY|\b(?:imsi|imei|iccid|msisdn)\b)",
    re.IGNORECASE,
)

TOP_LEVEL_KEYS = {
    "evidenceKind",
    "revision",
    "version",
    "rollbackVersion",
    "owner",
    "packageSha256",
    "unknowns",
    "unsafeWrites",
    "unexplainedRestarts",
    "observedRestarts",
    "monitoringGaps",
    "flashWrites",
    "measurements",
    "staging",
    "live",
    "rollback",
    "reliability",
}

MEASUREMENT_KEYS = {"daemonBytes", "webBytes", "steadyAnonKiB"}
SCENARIO_KEYS = {"role", "firmware", "elapsedSeconds", "packageSha256", "reportSha256", "checks"}

SCENARIO_REQUIRED_CHECKS = {
    "staging": {"tls", "auth", "ui", "cli", "inactivePlan", "usbAdb", "memory"},
    "live": {"activeBearer", "downstreamV4", "downstreamV6", "route10Restored", "serviceVerified"},
    "rollback": {"v6Migration", "pendingTrialRestart", "nMinusOne", "accessRestored", "pathsRestored"},
    "reliability": {
        "noSim",
        "controllerLoss",
        "management",
        "offload",
        "memoryStable",
        "gapsReviewed",
        "flashReviewed",
    },
}


class ValidationError(Exception):
    pass


def fail(msg: str) -> None:
    raise ValidationError(msg)


def check_regular_nonempty_file(path: str, label: str) -> bytes:
    if os.path.islink(path):
        fail(f"{label} must be a regular file, not a symlink")
    if not os.path.isfile(path):
        fail(f"{label} is missing or not a regular file")
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) == 0:
        fail(f"{label} must be nonempty")
    return data


def no_dup_pairs(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            fail(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def require_nonempty_str(val, name: str) -> str:
    if type(val) is not str or not val.strip():
        fail(f"{name} must be a nonempty string")
    if SECRET_OR_ID_RE.search(val):
        fail(f"{name} appears to contain a secret or subscriber identifier")
    return val


def require_nonneg_int(val, name: str) -> int:
    if type(val) is not int or val < 0:
        fail(f"{name} must be a nonnegative integer")
    return val


def require_pos_int(val, name: str, maximum: int) -> int:
    if type(val) is not int or val <= 0:
        fail(f"{name} must be a positive integer")
    if val > maximum:
        fail(f"{name}={val} exceeds limit {maximum}")
    return val


def parse_version_tuple(val: str, name: str) -> tuple[int, int, int, int]:
    if type(val) is not str:
        fail(f"{name} must be a string")
    m = PKG_VERSION_RE.match(val)
    if not m:
        fail(f"{name} must match <major>.<minor>.<patch>-<positive-rev>")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))


def validate_manifest_bytes(raw: bytes) -> dict:
    if len(raw) > MAX_MANIFEST_BYTES:
        fail(f"manifest exceeds {MAX_MANIFEST_BYTES} bytes ({len(raw)})")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        fail(f"manifest is not valid UTF-8: {exc}")
    if SECRET_OR_ID_RE.search(text):
        fail("manifest contains forbidden secret or subscriber identifier token")
    try:
        doc = json.loads(text, object_pairs_hook=no_dup_pairs)
    except json.JSONDecodeError as exc:
        fail(f"manifest is not valid JSON: {exc}")
    if type(doc) is not dict:
        fail("manifest root must be a JSON object")

    keys = set(doc.keys())
    if keys != TOP_LEVEL_KEYS:
        missing = sorted(TOP_LEVEL_KEYS - keys)
        extra = sorted(keys - TOP_LEVEL_KEYS)
        fail(f"top-level key mismatch (missing={missing}, extra={extra})")

    if doc["evidenceKind"] != "hardware":
        fail(f"evidenceKind must be 'hardware', got {doc['evidenceKind']!r}")

    rev = doc["revision"]
    if type(rev) is not str or not SHA1_RE.match(rev):
        fail("revision must be a full lowercase 40-hex Git SHA-1")

    ver = doc["version"]
    if type(ver) is not str or not V7_VERSION_RE.match(ver):
        fail("version must match 7.0.0-<positive-integer>")
    ver_tuple = parse_version_tuple(ver, "version")

    rb = doc["rollbackVersion"]
    rb_tuple = parse_version_tuple(rb, "rollbackVersion")
    if rb_tuple >= ver_tuple:
        fail(f"rollbackVersion ({rb}) must be strictly older than version ({ver})")

    require_nonempty_str(doc["owner"], "owner")

    pkg_sha = doc["packageSha256"]
    if type(pkg_sha) is not str or not SHA256_RE.match(pkg_sha):
        fail("packageSha256 must be lowercase 64-hex SHA-256")

    if doc["unknowns"] != []:
        fail("unknowns must be an empty JSON array []")

    if type(doc["unsafeWrites"]) is not int or doc["unsafeWrites"] != 0:
        fail("unsafeWrites must be integer 0")
    if type(doc["unexplainedRestarts"]) is not int or doc["unexplainedRestarts"] != 0:
        fail("unexplainedRestarts must be integer 0")

    require_nonneg_int(doc["observedRestarts"], "observedRestarts")
    require_nonneg_int(doc["monitoringGaps"], "monitoringGaps")
    require_nonneg_int(doc["flashWrites"], "flashWrites")

    meas = doc["measurements"]
    if type(meas) is not dict or set(meas.keys()) != MEASUREMENT_KEYS:
        fail("measurements must contain exact keys daemonBytes, webBytes, steadyAnonKiB")
    require_pos_int(meas["daemonBytes"], "measurements.daemonBytes", MAX_DAEMON_BYTES)
    require_pos_int(meas["webBytes"], "measurements.webBytes", MAX_WEB_BYTES)
    require_pos_int(meas["steadyAnonKiB"], "measurements.steadyAnonKiB", MAX_STEADY_ANON_KIB)

    for role, req_checks in SCENARIO_REQUIRED_CHECKS.items():
        sc = doc[role]
        if type(sc) is not dict or set(sc.keys()) != SCENARIO_KEYS:
            fail(f"{role} must be an object with exact keys {sorted(SCENARIO_KEYS)}")
        if sc["role"] != role:
            fail(f"{role}.role must equal {role!r}")
        require_nonempty_str(sc["firmware"], f"{role}.firmware")
        require_nonneg_int(sc["elapsedSeconds"], f"{role}.elapsedSeconds")
        sc_pkg_sha = sc["packageSha256"]
        if type(sc_pkg_sha) is not str or not SHA256_RE.match(sc_pkg_sha):
            fail(f"{role}.packageSha256 must be lowercase 64-hex SHA-256")
        if sc_pkg_sha != pkg_sha:
            fail(f"{role}.packageSha256 must match top-level packageSha256")
        rep_sha = sc["reportSha256"]
        if type(rep_sha) is not str or not SHA256_RE.match(rep_sha):
            fail(f"{role}.reportSha256 must be lowercase 64-hex SHA-256")
        if rep_sha == pkg_sha:
            fail(f"{role}.reportSha256 cannot equal packageSha256")
        checks = sc["checks"]
        if type(checks) is not dict or set(checks.keys()) != req_checks:
            fail(f"{role}.checks must contain exact keys {sorted(req_checks)}")
        for ck in req_checks:
            if type(checks[ck]) is not bool or checks[ck] is not True:
                fail(f"{role}.checks.{ck} must be boolean true")

    return doc


def validate_manifest_file(path: str) -> dict:
    raw = check_regular_nonempty_file(path, f"manifest ({path})")
    return validate_manifest_bytes(raw)


def validate_verify_dir(dir_path: str) -> dict:
    if os.path.islink(dir_path) or not os.path.isdir(dir_path):
        fail(f"evidence directory missing or not a directory: {dir_path}")

    manifest_path = os.path.join(dir_path, "manifest.json")
    doc = validate_manifest_file(manifest_path)

    pkg_path = os.path.join(dir_path, "candidate.ipk")
    pkg_bytes = check_regular_nonempty_file(pkg_path, "candidate.ipk")
    pkg_digest = hashlib.sha256(pkg_bytes).hexdigest()
    if pkg_digest != doc["packageSha256"]:
        fail(f"candidate.ipk sha256 {pkg_digest} != manifest packageSha256 {doc['packageSha256']}")

    for role in ("staging", "live", "rollback", "reliability"):
        rep_name = f"{role}.report"
        rep_path = os.path.join(dir_path, rep_name)
        rep_bytes = check_regular_nonempty_file(rep_path, rep_name)
        rep_digest = hashlib.sha256(rep_bytes).hexdigest()
        want_digest = doc[role]["reportSha256"]
        if rep_digest != want_digest:
            fail(f"{rep_name} sha256 {rep_digest} != {role}.reportSha256 {want_digest}")
        if rep_bytes == pkg_bytes:
            fail(f"{rep_name} bytes match candidate.ipk (package cannot serve as report)")

    return doc


def run_self_test() -> None:
    passed = 0
    failed = 0

    def expect_pass(name: str, fn) -> None:
        nonlocal passed, failed
        try:
            fn()
            passed += 1
        except Exception as exc:
            failed += 1
            print(f"FAIL (expected pass): {name}: {exc}", file=sys.stderr)

    def expect_fail(name: str, fn) -> None:
        nonlocal passed, failed
        try:
            fn()
        except ValidationError:
            passed += 1
        except Exception as exc:
            failed += 1
            print(f"FAIL (unexpected exception): {name}: {exc}", file=sys.stderr)
        else:
            failed += 1
            print(f"FAIL (expected rejection): {name}", file=sys.stderr)

    tmp = tempfile.mkdtemp(prefix="v7-release-selftest-")
    try:
        pkg_bytes = b"fake-ipk-payload-for-selftest-only"
        pkg_sha = hashlib.sha256(pkg_bytes).hexdigest()
        reports = {}
        report_shas = {}
        for role in ("staging", "live", "rollback", "reliability"):
            b = f"redacted {role} hardware qualification report\n".encode("utf-8")
            reports[role] = b
            report_shas[role] = hashlib.sha256(b).hexdigest()

        good = {
            "evidenceKind": "hardware",
            "revision": "a" * 40,
            "version": "7.0.0-1",
            "rollbackVersion": "6.2.1-1",
            "owner": "operator-alias",
            "packageSha256": pkg_sha,
            "unknowns": [],
            "unsafeWrites": 0,
            "unexplainedRestarts": 0,
            "observedRestarts": 2,
            "monitoringGaps": 0,
            "flashWrites": 14,
            "measurements": {
                "daemonBytes": MAX_DAEMON_BYTES,
                "webBytes": MAX_WEB_BYTES,
                "steadyAnonKiB": MAX_STEADY_ANON_KIB,
            },
            "staging": {
                "role": "staging",
                "firmware": "RM551EGL00AAR02A02M8G",
                "elapsedSeconds": 0,
                "packageSha256": pkg_sha,
                "reportSha256": report_shas["staging"],
                "checks": {k: True for k in SCENARIO_REQUIRED_CHECKS["staging"]},
            },
            "live": {
                "role": "live",
                "firmware": "RM551EGL00AAR02A02M8G",
                "elapsedSeconds": 120,
                "packageSha256": pkg_sha,
                "reportSha256": report_shas["live"],
                "checks": {k: True for k in SCENARIO_REQUIRED_CHECKS["live"]},
            },
            "rollback": {
                "role": "rollback",
                "firmware": "RM551EGL00AAR02A02M8G",
                "elapsedSeconds": 45,
                "packageSha256": pkg_sha,
                "reportSha256": report_shas["rollback"],
                "checks": {k: True for k in SCENARIO_REQUIRED_CHECKS["rollback"]},
            },
            "reliability": {
                "role": "reliability",
                "firmware": "RM551EGL00AAR02A02M8G",
                "elapsedSeconds": 90,
                "packageSha256": pkg_sha,
                "reportSha256": report_shas["reliability"],
                "checks": {k: True for k in SCENARIO_REQUIRED_CHECKS["reliability"]},
            },
        }

        def populate_dir(d: str, manifest_obj=None) -> None:
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "candidate.ipk"), "wb") as fh:
                fh.write(pkg_bytes)
            for role, data in reports.items():
                with open(os.path.join(d, f"{role}.report"), "wb") as fh:
                    fh.write(data)
            with open(os.path.join(d, "manifest.json"), "wb") as fh:
                fh.write(json.dumps(manifest_obj if manifest_obj is not None else good).encode("utf-8"))

        good_dir = os.path.join(tmp, "good-dir")
        populate_dir(good_dir)
        expect_pass("valid single manifest", lambda: validate_manifest_file(os.path.join(good_dir, "manifest.json")))
        expect_pass("valid --verify-files dir", lambda: validate_verify_dir(good_dir))

        def check_bad_doc(label: str, mutator) -> None:
            d = copy.deepcopy(good)
            mutator(d)
            raw = json.dumps(d).encode("utf-8")
            expect_fail(label, lambda: validate_manifest_bytes(raw))

        # 1. Missing every top-level key (17)
        for k in sorted(TOP_LEVEL_KEYS):
            check_bad_doc(f"missing top-level key {k}", lambda d, k=k: d.pop(k))

        # 2. Extra top-level key & structural / encoding errors (10)
        check_bad_doc("extra top-level key", lambda d: d.__setitem__("extraField", 1))
        expect_fail("root JSON array", lambda: validate_manifest_bytes(b"[]"))
        expect_fail("root JSON null", lambda: validate_manifest_bytes(b"null"))
        expect_fail("invalid UTF-8", lambda: validate_manifest_bytes(b"\xff\xfe"))
        expect_fail("malformed JSON", lambda: validate_manifest_bytes(b"{not-json"))
        expect_fail("duplicate JSON key", lambda: validate_manifest_bytes(b'{"a":1,"a":2}'))
        oversized = copy.deepcopy(good)
        oversized["owner"] = "x" * MAX_MANIFEST_BYTES
        expect_fail("oversized > 65536 bytes", lambda: validate_manifest_bytes(json.dumps(oversized).encode("utf-8")))

        sym_manifest = os.path.join(tmp, "sym-manifest.json")
        os.symlink(os.path.join(good_dir, "manifest.json"), sym_manifest)
        expect_fail("symlink manifest file", lambda: validate_manifest_file(sym_manifest))
        empty_manifest = os.path.join(tmp, "empty-manifest.json")
        open(empty_manifest, "wb").close()
        expect_fail("empty manifest file", lambda: validate_manifest_file(empty_manifest))
        expect_fail("missing manifest file", lambda: validate_manifest_file(os.path.join(tmp, "nope.json")))

        # 3. evidenceKind, revision, version, rollbackVersion, owner, packageSha256
        for bad_kind in ("synthetic", "", "ci", None, 1, True):
            check_bad_doc(f"bad evidenceKind {bad_kind!r}", lambda d, v=bad_kind: d.__setitem__("evidenceKind", v))
        for bad_rev in ("A" * 40, "a" * 39, "a" * 41, "g" * 40, "HEAD", "", 123):
            check_bad_doc(f"bad revision {bad_rev!r}", lambda d, v=bad_rev: d.__setitem__("revision", v))
        for bad_ver in ("6.2.1-1", "7.0.0", "7.0.0-0", "7.0.1-1", "7.0.0-1a", "v7.0.0-1", "", None):
            check_bad_doc(f"bad version {bad_ver!r}", lambda d, v=bad_ver: d.__setitem__("version", v))
        for bad_rb in ("7.0.0-1", "7.0.0-2", "7.1.0-1", "6.2.1", "6.2.1-0", "", 621):
            check_bad_doc(f"bad rollbackVersion {bad_rb!r}", lambda d, v=bad_rb: d.__setitem__("rollbackVersion", v))
        for bad_owner in ("", "   ", 123, None, "qmt_" + "0" * 16 + "_" + "a" * 64, "imsi-leak"):
            check_bad_doc(f"bad owner {bad_owner!r}", lambda d, v=bad_owner: d.__setitem__("owner", v))
        for bad_sha in ("A" * 64, "a" * 63, "a" * 65, "z" * 64, "", 123):
            check_bad_doc(f"bad packageSha256 {bad_sha!r}", lambda d, v=bad_sha: d.__setitem__("packageSha256", v))

        # 4. unknowns & integer counters
        for bad_unk in (["gap"], "none", {}, None, 0):
            check_bad_doc(f"bad unknowns {bad_unk!r}", lambda d, v=bad_unk: d.__setitem__("unknowns", v))
        for fld in ("unsafeWrites", "unexplainedRestarts"):
            for bad_zero in (1, -1, False, True, 0.0, "0", None):
                check_bad_doc(f"bad {fld} {bad_zero!r}", lambda d, f=fld, v=bad_zero: d.__setitem__(f, v))
        for fld in ("observedRestarts", "monitoringGaps", "flashWrites"):
            for bad_nn in (-1, False, True, 1.5, "0", None):
                check_bad_doc(f"bad {fld} {bad_nn!r}", lambda d, f=fld, v=bad_nn: d.__setitem__(f, v))

        # 5. measurements
        for k in MEASUREMENT_KEYS:
            check_bad_doc(f"measurements missing {k}", lambda d, k=k: d["measurements"].pop(k))
        check_bad_doc("measurements extra key", lambda d: d["measurements"].__setitem__("extra", 1))
        for k, limit in (("daemonBytes", MAX_DAEMON_BYTES), ("webBytes", MAX_WEB_BYTES), ("steadyAnonKiB", MAX_STEADY_ANON_KIB)):
            for bad_m in (0, -1, limit + 1, True, False, float(limit), str(limit), None):
                check_bad_doc(
                    f"measurements.{k} invalid {bad_m!r}",
                    lambda d, k=k, v=bad_m: d["measurements"].__setitem__(k, v),
                )

        # 6. All 4 scenarios & every check key
        for role, req_checks in SCENARIO_REQUIRED_CHECKS.items():
            for k in sorted(SCENARIO_KEYS):
                check_bad_doc(f"{role} missing {k}", lambda d, r=role, k=k: d[r].pop(k))
            check_bad_doc(f"{role} extra key", lambda d, r=role: d[r].__setitem__("extra", True))
            check_bad_doc(f"{role} wrong role", lambda d, r=role: d[r].__setitem__("role", "other"))
            for bad_fw in ("", "   ", None, 42, "IMEI 12345"):
                check_bad_doc(f"{role} bad firmware {bad_fw!r}", lambda d, r=role, v=bad_fw: d[r].__setitem__("firmware", v))
            for bad_el in (-1, False, True, 1.2, "10", None):
                check_bad_doc(f"{role} bad elapsedSeconds {bad_el!r}", lambda d, r=role, v=bad_el: d[r].__setitem__("elapsedSeconds", v))
            check_bad_doc(f"{role} mismatched packageSha256", lambda d, r=role: d[r].__setitem__("packageSha256", "b" * 64))
            for bad_rsha in ("bad", "B" * 64, pkg_sha, None):
                check_bad_doc(f"{role} bad reportSha256 {bad_rsha!r}", lambda d, r=role, v=bad_rsha: d[r].__setitem__("reportSha256", v))
            check_bad_doc(f"{role} checks non-dict", lambda d, r=role: d[r].__setitem__("checks", []))
            check_bad_doc(f"{role} checks extra key", lambda d, r=role: d[r]["checks"].__setitem__("extraCheck", True))
            for ck in sorted(req_checks):
                check_bad_doc(f"{role}.checks missing {ck}", lambda d, r=role, c=ck: d[r]["checks"].pop(c))
                for bad_bool in (False, 1, 0, "true", None):
                    check_bad_doc(
                        f"{role}.checks.{ck} invalid {bad_bool!r}",
                        lambda d, r=role, c=ck, v=bad_bool: d[r]["checks"].__setitem__(c, v),
                    )

        # 7. --verify-files negative tests
        expect_fail("verify-files missing dir", lambda: validate_verify_dir(os.path.join(tmp, "absent-dir")))
        all_files = ["manifest.json", "candidate.ipk", "staging.report", "live.report", "rollback.report", "reliability.report"]
        for fname in all_files:
            d_miss = os.path.join(tmp, f"dir-miss-{fname}")
            populate_dir(d_miss)
            os.unlink(os.path.join(d_miss, fname))
            expect_fail(f"verify-files missing {fname}", lambda d=d_miss: validate_verify_dir(d))

            d_empty = os.path.join(tmp, f"dir-empty-{fname}")
            populate_dir(d_empty)
            open(os.path.join(d_empty, fname), "wb").close()
            expect_fail(f"verify-files empty {fname}", lambda d=d_empty: validate_verify_dir(d))

            d_sym = os.path.join(tmp, f"dir-sym-{fname}")
            populate_dir(d_sym)
            os.unlink(os.path.join(d_sym, fname))
            os.symlink(os.path.join(good_dir, fname), os.path.join(d_sym, fname))
            expect_fail(f"verify-files symlink {fname}", lambda d=d_sym: validate_verify_dir(d))

        d_bad_ipk = os.path.join(tmp, "bad-ipk-bytes")
        populate_dir(d_bad_ipk)
        with open(os.path.join(d_bad_ipk, "candidate.ipk"), "wb") as fh:
            fh.write(b"tampered-ipk")
        expect_fail("verify-files wrong candidate.ipk digest", lambda: validate_verify_dir(d_bad_ipk))

        for role in ("staging", "live", "rollback", "reliability"):
            d_bad_rep = os.path.join(tmp, f"bad-rep-{role}")
            populate_dir(d_bad_rep)
            with open(os.path.join(d_bad_rep, f"{role}.report"), "wb") as fh:
                fh.write(b"tampered-report")
            expect_fail(f"verify-files wrong {role}.report digest", lambda d=d_bad_rep: validate_verify_dir(d))

            d_pkg_as_rep = os.path.join(tmp, f"pkg-as-rep-{role}")
            bad_m = copy.deepcopy(good)
            bad_m[role]["reportSha256"] = pkg_sha
            populate_dir(d_pkg_as_rep, bad_m)
            with open(os.path.join(d_pkg_as_rep, f"{role}.report"), "wb") as fh:
                fh.write(pkg_bytes)
            expect_fail(f"verify-files package used as {role}.report", lambda d=d_pkg_as_rep: validate_verify_dir(d))

    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"test-v7-release self-test: {passed} passed, {failed} failed")
    if failed != 0:
        sys.exit(1)


mode = sys.argv[1]
target = sys.argv[2]

try:
    if mode == "self-test":
        run_self_test()
    elif mode == "manifest":
        doc = validate_manifest_file(target)
        print(f"v7 release manifest OK: {doc['version']} rev={doc['revision'][:12]} pkg={doc['packageSha256'][:12]}")
    elif mode == "verify-files":
        doc = validate_verify_dir(target)
        print(f"v7 release files OK: {doc['version']} rev={doc['revision'][:12]} pkg={doc['packageSha256'][:12]}")
    else:
        print(f"unknown mode: {mode}", file=sys.stderr)
        sys.exit(2)
except ValidationError as exc:
    print(f"v7 release validation error: {exc}", file=sys.stderr)
    sys.exit(1)
PY
