#!/usr/bin/env python3
"""Integration check for Task 15: Test harness containers (reader, flood, rogue)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
POC_DIR = REPO_ROOT / "poc"
COMPOSE_FILE = POC_DIR / "compose.yaml"


def fail(reason: str) -> int:
    print(f"FAIL check_tools: {reason}", flush=True)
    return 1


def run(
    cmd: list[str],
    *,
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = 300,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        input=input_bytes,
        env=env,
        capture_output=True,
        timeout=timeout,
    )


def compose(
    *args: str,
    profiles: tuple[str, ...] = (),
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = 300,
) -> subprocess.CompletedProcess[bytes]:
    cmd = ["docker", "compose", "-f", str(COMPOSE_FILE)]
    for prof in profiles:
        cmd.extend(["--profile", prof])
    cmd.extend(args)
    return run(cmd, input_bytes=input_bytes, env=env, timeout=timeout)


def dexec(
    service: str,
    cmd: list[str],
    *,
    profiles: tuple[str, ...] = (),
    input_bytes: bytes | None = None,
    timeout: float = 120,
) -> subprocess.CompletedProcess[bytes]:
    return compose(
        "exec",
        "-T",
        service,
        *cmd,
        profiles=profiles,
        input_bytes=input_bytes,
        timeout=timeout,
    )


def wait_until(pred, timeout_s: float, interval_s: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while True:
        if pred():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(interval_s, remaining))


def get_front_instance_addr(front: str) -> str:
    res = dexec(front, ["cat", "/run/onion/instance/hostname"], timeout=30)
    if res.returncode != 0:
        raise RuntimeError(
            f"failed to read {front} instance hostname: "
            f"{res.stderr.decode(errors='replace').strip()}"
        )
    addr = res.stdout.decode("utf-8").strip().lower()
    if not addr.endswith(".onion"):
        raise RuntimeError(f"unexpected {front} hostname: {addr!r}")
    return addr


def reader_tor_bootstrapped() -> bool:
    res = dexec(
        "reader",
        [
            "python3",
            "-c",
            "from stem.control import Controller; "
            "c = Controller.from_port('127.0.0.1', 9059); "
            "c.authenticate(); "
            "print(c.get_info('status/bootstrap-phase'))",
        ],
        timeout=15,
    )
    return res.returncode == 0 and b"PROGRESS=100" in res.stdout


def flood_tor_bootstrapped() -> bool:
    res = dexec("flood", ["test", "-f", "/run/flood/ready"], profiles=("flood",), timeout=15)
    return res.returncode == 0


def main() -> int:
    # 0. Unit tests for reader/measure.py
    pytest_res = compose(
        "run",
        "--rm",
        "reader",
        "pytest",
        "-q",
        "/opt/reader/tests",
        timeout=120,
    )
    if pytest_res.returncode != 0:
        detail = (
            pytest_res.stderr.decode(errors="replace").strip()
            or pytest_res.stdout.decode(errors="replace").strip()
        )
        return fail(f"unit tests failed (rc={pytest_res.returncode}): {detail}")

    flood_present = (POC_DIR / "flood" / "flood.py").is_file()
    try:
        # Ensure reader is up and bootstrapped
        up_reader = compose("up", "-d", "reader", timeout=120)
        if up_reader.returncode != 0:
            return fail(
                f"failed to start reader: {up_reader.stderr.decode(errors='replace').strip()}"
            )
        if not wait_until(reader_tor_bootstrapped, timeout_s=120, interval_s=2.0):
            log_tail = dexec("reader", ["tail", "-n", "30", "/run/reader/tor.log"], timeout=15)
            return fail(
                f"reader tor did not bootstrap within 120s: "
                f"{log_tail.stdout.decode(errors='replace').strip()}"
            )

        # Read front1 and front2 instance addresses
        try:
            front1_addr = get_front_instance_addr("front1")
            front2_addr = get_front_instance_addr("front2")
        except RuntimeError as exc:
            return fail(str(exc))

        # (a) 5-attempt measure.py against front1 succeeds >= 4/5
        meas_res = dexec(
            "reader",
            [
                "python3",
                "/opt/reader/measure.py",
                "--target",
                front1_addr,
                "--path",
                "/",
                "--attempts",
                "5",
                "--concurrency",
                "2",
                "--timeout",
                "60",
                "--markers",
                "/opt/markers.txt",
            ],
            timeout=240,
        )
        if meas_res.returncode != 0:
            return fail(
                f"(a) measure.py exited {meas_res.returncode}: "
                f"{meas_res.stderr.decode(errors='replace').strip() or meas_res.stdout.decode(errors='replace').strip()}"
            )
        try:
            summary = json.loads(meas_res.stdout.decode("utf-8").strip())
        except json.JSONDecodeError as exc:
            return fail(f"(a) invalid JSON from measure.py: {exc}: {meas_res.stdout!r}")

        if summary.get("attempts") != 5 or int(summary.get("successes", 0)) < 4:
            return fail(f"(a) measure.py expected >= 4/5 successes against front1, got {summary}")

        # (b) 30s flood.py --mode intro --rate 5 against front1 reports achieved_rate within +-20% of 5
        if not flood_present:
            print("[check_tools] SKIP (b): poc/flood not present", flush=True)
        else:
            up_flood = compose("up", "-d", "flood", profiles=("flood",), timeout=120)
            if up_flood.returncode != 0:
                return fail(
                    f"(b) failed to start flood: {up_flood.stderr.decode(errors='replace').strip()}"
                )
            if not wait_until(flood_tor_bootstrapped, timeout_s=150, interval_s=2.0):
                return fail("(b) flood Tor clients did not finish bootstrapping within 150s")

            flood_res = dexec(
                "flood",
                [
                    "python3",
                    "/opt/flood/flood.py",
                    "--mode",
                    "intro",
                    "--target",
                    front1_addr,
                    "--rate",
                    "5",
                    "--duration",
                    "30",
                ],
                profiles=("flood",),
                timeout=90,
            )
            if flood_res.returncode != 0:
                return fail(
                    f"(b) flood.py exited {flood_res.returncode}: "
                    f"{flood_res.stderr.decode(errors='replace').strip() or flood_res.stdout.decode(errors='replace').strip()}"
                )

            flood_lines = [
                line.strip()
                for line in flood_res.stdout.decode("utf-8", errors="replace").splitlines()
                if line.strip()
            ]
            if not flood_lines:
                return fail("(b) flood.py produced no JSON output lines")

            parsed_lines: list[dict] = []
            for raw_line in flood_lines:
                try:
                    parsed_lines.append(json.loads(raw_line))
                except json.JSONDecodeError as exc:
                    return fail(f"(b) malformed JSON line from flood.py: {exc}: {raw_line!r}")

            final_report = parsed_lines[-1]
            for key in ("t", "attempted", "achieved_rate", "server_closed"):
                if key not in final_report:
                    return fail(f"(b) flood.py JSON missing key {key!r}: {final_report}")

            achieved = float(final_report["achieved_rate"])
            if not (4.0 <= achieved <= 6.0):
                return fail(
                    f"(b) flood.py achieved_rate={achieved:.3f} outside [4.0, 6.0] (±20% of 5): {parsed_lines}"
                )

            # Stop flood before starting rogue check
            compose("rm", "-sf", "flood", profiles=("flood",), timeout=60)

        # (c) rogue in front-clone mode, given front2's piped keys, reports same hostname as front2
        # Clean up any leftover rogue container first
        compose("rm", "-sf", "rogue", profiles=("rogue",), timeout=60)

        rogue_env = os.environ.copy()
        rogue_env["ROGUE_MODE"] = "front-clone"
        up_rogue = compose("up", "-d", "rogue", profiles=("rogue",), env=rogue_env, timeout=120)
        if up_rogue.returncode != 0:
            return fail(
                f"(c) failed to start rogue: {up_rogue.stderr.decode(errors='replace').strip()}"
            )

        # Pipe front2's /run/onion/instance key files into rogue:/run/onion/instance/
        for fname in ("hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"):
            src_res = dexec("front2", ["cat", f"/run/onion/instance/{fname}"], timeout=20)
            if src_res.returncode != 0 or not src_res.stdout:
                return fail(f"(c) failed to read front2 /run/onion/instance/{fname}")
            dst_res = dexec(
                "rogue",
                ["sh", "-c", f"mkdir -p /run/onion/instance && cat > /run/onion/instance/{fname}"],
                profiles=("rogue",),
                input_bytes=src_res.stdout,
                timeout=20,
            )
            if dst_res.returncode != 0:
                return fail(
                    f"(c) failed to pipe {fname} to rogue: "
                    f"{dst_res.stderr.decode(errors='replace').strip()}"
                )

        # Wait until rogue's tor has bootstrapped and loaded the cloned hidden service
        rogue_reported: dict[str, str] = {}

        def rogue_ready() -> bool:
            check_script = r"""
import pathlib, sys
from stem.control import Controller

hn = pathlib.Path("/run/onion/instance/hostname").read_text(encoding="utf-8").strip().lower()
with Controller.from_port("127.0.0.1", 9051) as ctrl:
    ctrl.authenticate()
    phase = ctrl.get_info("status/bootstrap-phase")
    if "PROGRESS=100" not in phase:
        sys.exit(2)
log_path = pathlib.Path("/run/onion/rogue.log")
if not log_path.is_file() or hn not in log_path.read_text(encoding="utf-8"):
    sys.exit(3)
print(hn)
"""
            res = dexec("rogue", ["python3", "-c", check_script], profiles=("rogue",), timeout=15)
            if res.returncode == 0 and res.stdout.strip():
                rogue_reported["hostname"] = res.stdout.decode("utf-8").strip().lower()
                return True
            return False

        if not wait_until(rogue_ready, timeout_s=90, interval_s=2.0):
            tor_log = dexec("rogue", ["tail", "-n", "40", "/run/onion/tor.log"], profiles=("rogue",), timeout=15)
            rogue_log = dexec("rogue", ["cat", "/run/onion/rogue.log"], profiles=("rogue",), timeout=15)
            return fail(
                "(c) rogue front-clone did not bootstrap/report hostname within 90s; "
                f"rogue.log={rogue_log.stdout.decode(errors='replace')!r}, "
                f"tor.log={tor_log.stdout.decode(errors='replace')!r}"
            )

        if rogue_reported.get("hostname") != front2_addr:
            return fail(
                f"(c) rogue hostname {rogue_reported.get('hostname')!r} != front2 {front2_addr!r}"
            )

        # Also verify rogue's local nginx serves ROGUE
        # (nginx listens with proxy_protocol, so send a minimal PROXY v1 header over localhost)
        nginx_chk = dexec(
            "rogue",
            [
                "python3",
                "-c",
                "import socket; s=socket.create_connection(('127.0.0.1', 8080), 5); "
                "s.sendall(b'PROXY TCP4 127.0.0.1 127.0.0.1 12345 8080\\r\\n"
                "GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n'); "
                "chunks=[]; "
                "exec('while True:\\n c=s.recv(4096)\\n if not c: break\\n chunks.append(c)'); "
                "s.close(); data=b''.join(chunks); "
                "assert b'ROGUE' in data, f'missing ROGUE in {data!r}'",
            ],
            profiles=("rogue",),
            timeout=15,
        )
        if nginx_chk.returncode != 0:
            return fail(
                f"(c) rogue nginx did not serve ROGUE page: "
                f"{nginx_chk.stderr.decode(errors='replace').strip()}"
            )

    finally:
        # Always tear down rogue (and flood if present) so front2 is not left cloned and dropped by balancer guard.
        compose("rm", "-sf", "rogue", profiles=("rogue",), timeout=60)
        if flood_present:
            compose("rm", "-sf", "flood", profiles=("flood",), timeout=60)

    print("PASS check_tools", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
