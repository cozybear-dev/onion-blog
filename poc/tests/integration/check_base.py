#!/usr/bin/env python3
"""Integration check for Task 2: poc-base image, apt-over-Tor fail-closed build, and internal tornet."""

from __future__ import annotations

import re
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
POC_DIR = REPO_ROOT / "poc"
COMPOSE_FILE = POC_DIR / "compose.yaml"
BUILD_SH = POC_DIR / "bin" / "build.sh"
EGRESS_CHECK = POC_DIR / "egress" / "check.sh"


def run(
    cmd: list[str],
    *,
    cwd: Path = REPO_ROOT,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def fail(reason: str) -> int:
    print(f"FAIL check_base: {reason}")
    return 1


def ensure_egress_healthy(max_wait_s: int = 90) -> tuple[bool, str]:
    start_res = run(["docker", "start", "egress"], timeout=30)
    if start_res.returncode != 0:
        return False, f"docker start egress failed: {(start_res.stderr or start_res.stdout).strip()}"

    deadline = time.monotonic() + max_wait_s
    last_err = ""
    while time.monotonic() < deadline:
        remaining = max(5, int(deadline - time.monotonic()))
        try:
            res = run(["bash", str(EGRESS_CHECK)], timeout=min(30, remaining))
            if res.returncode == 0:
                return True, ""
            last_err = (res.stderr or res.stdout).strip()
        except subprocess.TimeoutExpired:
            last_err = "egress/check.sh timed out while waiting for Tor bootstrap"
        time.sleep(3)

    return False, f"egress did not become healthy within {max_wait_s}s: {last_err}"


def main() -> int:
    egress_stopped = False
    failure_reason: str | None = None

    try:
        # (a) tor --version matches ^Tor version 0\.4\.
        res_a = run(["docker", "run", "--rm", "--pull=never", "--network", "none", "poc-base", "tor", "--version"], timeout=30)
        if res_a.returncode != 0:
            failure_reason = f"(a) tor --version failed (rc={res_a.returncode}): {(res_a.stderr or res_a.stdout).strip()}"
            return fail(failure_reason)
        first_line = (res_a.stdout.splitlines() or [""])[0].strip()
        if not re.match(r"^Tor version 0\.4\.", first_line):
            failure_reason = f"(a) unexpected tor version: {first_line!r}"
            return fail(failure_reason)

        # (b) Python packages import cleanly in poc-base
        res_b = run(
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "poc-base",
                "python3",
                "-c",
                "import stem, cryptography, yaml, pytest",
            ],
            timeout=30,
        )
        if res_b.returncode != 0:
            failure_reason = f"(b) python imports failed (rc={res_b.returncode}): {(res_b.stderr or res_b.stdout).strip()}"
            return fail(failure_reason)

        # (c) With egress stopped, build.sh fails closed (exits non-zero)
        if not BUILD_SH.is_file():
            failure_reason = f"(c) build script missing: {BUILD_SH}"
            return fail(failure_reason)

        egress_stopped = True
        stop_res = run(["docker", "stop", "egress"], timeout=30)
        if stop_res.returncode != 0:
            failure_reason = f"(c) failed to stop egress: {(stop_res.stderr or stop_res.stdout).strip()}"
            return fail(failure_reason)

        res_c = run(["bash", str(BUILD_SH), "libtest"], timeout=60)
        if res_c.returncode == 0:
            failure_reason = "(c) build.sh succeeded while egress was stopped (must fail closed)"
            return fail(failure_reason)

        # (d) poc_tornet has no route out
        up_res = run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "--profile",
                "probe",
                "up",
                "--no-start",
            ],
            timeout=60,
        )
        if up_res.returncode != 0:
            failure_reason = f"(d) compose up --no-start failed: {(up_res.stderr or up_res.stdout).strip()}"
            return fail(failure_reason)

        net_res = run(
            ["docker", "network", "inspect", "poc_tornet", "--format", "{{.Internal}}"],
            timeout=15,
        )
        if net_res.returncode != 0 or net_res.stdout.strip() != "true":
            failure_reason = (
                f"(d) poc_tornet missing or not internal "
                f"(rc={net_res.returncode}, out={net_res.stdout.strip()!r}, err={net_res.stderr.strip()!r})"
            )
            return fail(failure_reason)

        res_d = run(
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "poc_tornet",
                "poc-base",
                "curl",
                "-m",
                "5",
                "-sS",
                "https://1.1.1.1",
            ],
            timeout=30,
        )
        if res_d.returncode == 0:
            failure_reason = "(d) curl https://1.1.1.1 succeeded on poc_tornet (network must have no route out)"
            return fail(failure_reason)

    finally:
        if egress_stopped:
            ok, err = ensure_egress_healthy(max_wait_s=90)
            if not ok:
                if failure_reason is None:
                    failure_reason = f"cleanup: {err}"
                    print(f"FAIL check_base: {failure_reason}")
                else:
                    print(f"WARNING: {err}", file=sys.stderr)
                return 1

    print("PASS check_base")
    return 0


if __name__ == "__main__":
    sys.exit(main())
