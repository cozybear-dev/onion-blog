#!/usr/bin/env python3
"""Integration check for Task 12: Balancer (Onionbalance + guard)."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
POC_DIR = REPO_ROOT / "poc"
COMPOSE_FILE = POC_DIR / "compose.yaml"

STARTUP_TIMEOUT_S = 90
REQUIRED_PORTS = {22, 9050, 9051}


def make_dummy_v3_onion(seed: bytes) -> str:
    """Create a syntactically valid v3 .onion address with a valid checksum."""
    pubkey = hashlib.sha256(seed).digest()
    version = b"\x03"
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    addr = base64.b32encode(pubkey + checksum + version).decode("ascii").lower()
    return f"{addr}.onion"


def run(
    cmd: list[str],
    *,
    cwd: Path = REPO_ROOT,
    input_text: str | None = None,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def balancer_exec(
    cmd: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "balancer",
            *cmd,
        ],
        input_text=input_text,
        timeout=timeout,
    )


def fail(reason: str) -> int:
    print(f"FAIL check_balancer: {reason}")
    return 1


def parse_ss_listeners(output: str) -> list[tuple[str, int]]:
    """Parse `ss -Hltn` lines into (host, port) tuples."""
    listeners: list[tuple[str, int]] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        if local.startswith("["):
            # IPv6 bracket notation: [::1]:22
            host_part, sep, port_str = local.rpartition("]:")
            if not sep:
                raise ValueError(f"cannot parse ss local address: {local!r}")
            host = host_part[1:]
        else:
            host, sep, port_str = local.rpartition(":")
            if not sep:
                raise ValueError(f"cannot parse ss local address: {local!r}")
        listeners.append((host, int(port_str)))
    return listeners


def main() -> int:
    # Ensure tornet and balancer are up.
    up_tornet = run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "up",
            "-d",
            "tornet-init",
            "auth1",
            "auth2",
            "auth3",
            "relay",
        ],
        timeout=180,
    )
    if up_tornet.returncode != 0:
        err = (up_tornet.stderr or up_tornet.stdout).strip()
        return fail(f"failed to bring up tornet (rc={up_tornet.returncode}): {err}")

    up_bal = run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "up",
            "-d",
            "balancer",
        ],
        timeout=180,
    )
    if up_bal.returncode != 0:
        err = (up_bal.stderr or up_bal.stdout).strip()
        return fail(f"failed to bring up balancer (rc={up_bal.returncode}): {err}")

    # Wait for supervisor, tor, sshd, guard and required listening ports.
    deadline = time.monotonic() + STARTUP_TIMEOUT_S
    last_err = ""
    ready = False
    while time.monotonic() < deadline:
        st = balancer_exec(["supervisorctl", "status"], timeout=15)
        ss = balancer_exec(["ss", "-Hltn"], timeout=15)
        if st.returncode in (0, 3) and ss.returncode == 0:
            lines = {
                line.split()[0]: line.split()[1]
                for line in st.stdout.splitlines()
                if len(line.split()) >= 2
            }
            try:
                listeners = parse_ss_listeners(ss.stdout)
            except ValueError as exc:
                last_err = str(exc)
                time.sleep(2)
                continue
            ports = {port for _, port in listeners}
            if (
                lines.get("tor") == "RUNNING"
                and lines.get("sshd") == "RUNNING"
                and lines.get("guard") == "RUNNING"
                and REQUIRED_PORTS.issubset(ports)
            ):
                ready = True
                break
            last_err = f"supervisor={lines} ports={sorted(ports)}"
        else:
            last_err = (
                f"supervisorctl rc={st.returncode} out={st.stdout!r} err={st.stderr!r}; "
                f"ss rc={ss.returncode} err={ss.stderr!r}"
            )
        time.sleep(2)

    if not ready:
        return fail(f"balancer services did not become ready within {STARTUP_TIMEOUT_S}s: {last_err}")

    # (a) Without /run/ob/master.key, supervisor reports onionbalance as STOPPED.
    key_check = balancer_exec(["test", "!", "-e", "/run/ob/master.key"], timeout=15)
    if key_check.returncode != 0:
        return fail("(a) /run/ob/master.key unexpectedly exists on unprovisioned balancer")

    ob_status = balancer_exec(["supervisorctl", "status", "onionbalance"], timeout=15)
    ob_line = ob_status.stdout.strip()
    ob_parts = ob_line.split()
    if len(ob_parts) < 2 or ob_parts[0] != "onionbalance" or ob_parts[1] != "STOPPED":
        return fail(f"(a) expected onionbalance STOPPED, got rc={ob_status.returncode} out={ob_line!r} err={ob_status.stderr!r}")

    # (b) stat -f -c %T /run/ob is tmpfs.
    stat_res = balancer_exec(["stat", "-f", "-c", "%T", "/run/ob"], timeout=15)
    if stat_res.returncode != 0 or stat_res.stdout.strip() != "tmpfs":
        return fail(f"(b) expected /run/ob fstype tmpfs, got rc={stat_res.returncode} out={stat_res.stdout!r} err={stat_res.stderr!r}")

    # (c) ss -Hltn shows only loopback listeners (127.0.0.1, plus Docker's 127.0.0.11 DNS stub)
    # and ports 22, 9050, 9051 are listening on 127.0.0.1.
    ss_res = balancer_exec(["ss", "-Hltn"], timeout=15)
    if ss_res.returncode != 0:
        return fail(f"(c) ss -Hltn failed: {ss_res.stderr.strip()}")
    try:
        listeners = parse_ss_listeners(ss_res.stdout)
    except ValueError as exc:
        return fail(f"(c) {exc}")

    if not listeners:
        return fail("(c) no listening TCP sockets found")

    bad_listeners = [(h, p) for h, p in listeners if h not in ("127.0.0.1", "127.0.0.11")]
    if bad_listeners:
        return fail(f"(c) non-loopback listeners found: {bad_listeners}")

    loopback_ports = {p for h, p in listeners if h == "127.0.0.1"}
    missing_ports = REQUIRED_PORTS - loopback_ports
    if missing_ports:
        return fail(
            f"(c) expected ports {sorted(REQUIRED_PORTS)} on 127.0.0.1, "
            f"missing {sorted(missing_ports)} (have {sorted(loopback_ports)})"
        )

    # (d) guard.py --once --dry-run with an unreachable front logs a KEEP decision.
    orig_exists = balancer_exec(["test", "-e", "/var/lib/poc/fronts.json"], timeout=15).returncode == 0
    orig_fronts: str | None = None
    if orig_exists:
        read_orig = balancer_exec(["cat", "/var/lib/poc/fronts.json"], timeout=15)
        if read_orig.returncode != 0:
            return fail(f"(d) failed to back up existing fronts.json: {read_orig.stderr.strip()}")
        orig_fronts = read_orig.stdout

    test_front_name = "front-unreachable-test"
    test_fronts = [
        {
            "name": test_front_name,
            "instance": make_dummy_v3_onion(b"check-balancer-unreachable-instance"),
            "health": make_dummy_v3_onion(b"check-balancer-unreachable-health"),
        }
    ]

    try:
        write_res = balancer_exec(
            ["sh", "-c", "cat > /var/lib/poc/fronts.json"],
            input_text=json.dumps(test_fronts, indent=2) + "\n",
            timeout=15,
        )
        if write_res.returncode != 0:
            return fail(f"(d) failed to write test fronts.json: {write_res.stderr.strip()}")

        guard_res = balancer_exec(
            ["python3", "/opt/balancer/guard.py", "--once", "--dry-run"],
            timeout=90,
        )
        if guard_res.returncode != 0:
            return fail(
                f"(d) guard.py --once --dry-run exited {guard_res.returncode}: "
                f"out={guard_res.stdout.strip()!r} err={guard_res.stderr.strip()!r}"
            )

        log_res = balancer_exec(["cat", "/run/ob/guard.log"], timeout=15)
        if log_res.returncode != 0:
            return fail(f"(d) failed to read /run/ob/guard.log: {log_res.stderr.strip()}")

        combined_stdout = guard_res.stdout
        guard_log = log_res.stdout

        stdout_has_keep = any(
            test_front_name in line and "KEEP" in line
            for line in combined_stdout.splitlines()
        )
        log_has_keep = any(
            test_front_name in line and "KEEP" in line
            for line in guard_log.splitlines()
        )
        if not (stdout_has_keep and log_has_keep):
            return fail(
                f"(d) expected KEEP decision for {test_front_name} in stdout and /run/ob/guard.log; "
                f"stdout={combined_stdout!r} log_tail={guard_log.splitlines()[-10:]!r}"
            )
    finally:
        if orig_exists and orig_fronts is not None:
            balancer_exec(
                ["sh", "-c", "cat > /var/lib/poc/fronts.json"],
                input_text=orig_fronts,
                timeout=15,
            )
        else:
            balancer_exec(["rm", "-f", "/var/lib/poc/fronts.json"], timeout=15)

    print("PASS check_balancer")
    return 0


if __name__ == "__main__":
    sys.exit(main())
