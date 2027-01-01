#!/usr/bin/env python3
"""Regression test for Route10 IPC reply handling in r10-modem-ctl.

Verifies under a held daemon device lock (QM_LOCK_PATH):
1. Normal IPC reply (`ok: true`) prints daemon output and exits 0.
2. IPC exchange failure (truncated/closed socket) preserves `running=daemon` fallback while lock is held.
3. Explicit IPC refusal (`ok: false`) writes refusal error to stderr and exits nonzero WITHOUT blind `running=daemon` fallback.
"""

import fcntl
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


def resolve_bin() -> str:
    env_bin = os.environ.get("CELLCORE_BIN", "").strip()
    if env_bin:
        return env_bin
    for candidate in [
        "/scratch/cellcore-v7/target-m2/debug/cellcored",
        "target/debug/cellcored",
    ]:
        if os.path.isfile(candidate):
            return candidate
    raise SystemExit("Set CELLCORE_BIN to the built cellcored binary")


def serve_once(sock_path: str, reply_bytes: bytes | None) -> threading.Thread:
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(4)
    srv.settimeout(10.0)

    def _run() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(5.0)
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                if reply_bytes is not None:
                    conn.sendall(reply_bytes)
        finally:
            srv.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t


def run_r10(cellcore_bin: str, r10_link: str, sock_path: str, lock_path: str, cmd: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["QM_IPC_SOCKET"] = sock_path
    env["QM_LOCK_PATH"] = lock_path
    return subprocess.run(
        [r10_link, cmd],
        executable=cellcore_bin,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )


def main() -> int:
    cellcore_bin = resolve_bin()
    with tempfile.TemporaryDirectory(prefix="cellcore-r10-reply-") as td:
        tmp = Path(td)
        sock_path = str(tmp / "cellcored.sock")
        lock_path = str(tmp / "daemon.lock")
        r10_link = str(tmp / "r10-modem-ctl")
        os.symlink(cellcore_bin, r10_link)

        lock_f = open(lock_path, "w")
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            # 1. Normal ok=true reply
            t1 = serve_once(
                sock_path,
                (json.dumps({"ok": True, "output": "result=ok action=wan-restart\n", "error": None}) + "\n").encode(),
            )
            p1 = run_r10(cellcore_bin, r10_link, sock_path, lock_path, "wan-restart")
            t1.join(timeout=5)
            assert p1.returncode == 0, f"expected 0 on ok=true, got {p1.returncode} stderr={p1.stderr!r}"
            assert "result=ok action=wan-restart" in p1.stdout, f"unexpected stdout={p1.stdout!r}"

            # 2. IPC exchange failure under held daemon lock -> running=daemon preserved
            t2 = serve_once(sock_path, None)
            p2 = run_r10(cellcore_bin, r10_link, sock_path, lock_path, "wan-restart")
            t2.join(timeout=5)
            assert p2.returncode == 0, f"expected 0 on exchange failure while lock held, got {p2.returncode}"
            assert "state=in_progress running=daemon" in p2.stdout, f"expected running=daemon fallback, got stdout={p2.stdout!r}"

            # 3. Explicit IPC refusal (ok=false) under held daemon lock -> stderr refusal + nonzero exit
            refusal_msg = "refused: coordinator unavailable for wan-restart within 15s (RestoreFirst)"
            t3 = serve_once(
                sock_path,
                (json.dumps({"ok": False, "output": "", "error": refusal_msg}) + "\n").encode(),
            )
            p3 = run_r10(cellcore_bin, r10_link, sock_path, lock_path, "wan-restart")
            t3.join(timeout=5)
            assert p3.returncode != 0, (
                f"expected nonzero exit on explicit IPC refusal, got 0; stdout={p3.stdout!r} stderr={p3.stderr!r}"
            )
            assert "running=daemon" not in p3.stdout, (
                f"must NOT blindly claim running=daemon on explicit IPC refusal: stdout={p3.stdout!r}"
            )
            assert refusal_msg in p3.stderr or "refused" in p3.stderr.lower(), (
                f"expected explicit refusal on stderr, got stderr={p3.stderr!r}"
            )
        finally:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
            lock_f.close()

    print("test_route10_reply: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
