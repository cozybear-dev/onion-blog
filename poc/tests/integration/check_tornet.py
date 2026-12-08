#!/usr/bin/env python3
"""Integration check for Task 8: private Tor network (3 authorities + 15 relays)."""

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

TIMEOUT_S = 600
MIN_GUARD_HSDIR_RELAYS = 15

STEM_NS_SCRIPT = r"""
import json, sys
from stem.control import Controller

with Controller.from_port(address="127.0.0.1", port=9051) as ctrl:
    ctrl.authenticate()
    ns = ctrl.get_info("ns/all")

relays = []
current = None
for line in ns.splitlines():
    if line.startswith("r "):
        parts = line.split()
        current = {"nickname": parts[1] if len(parts) > 1 else "", "flags": []}
        relays.append(current)
    elif line.startswith("s ") and current is not None:
        current["flags"] = line.split()[1:]

guard_hsdir_all = [
    r["nickname"]
    for r in relays
    if "Guard" in r["flags"] and "HSDir" in r["flags"]
]
guard_hsdir_non_auth = [
    r["nickname"]
    for r in relays
    if "Guard" in r["flags"]
    and "HSDir" in r["flags"]
    and "Authority" not in r["flags"]
]

print(json.dumps({
    "total_entries": len(relays),
    "guard_hsdir_all": len(guard_hsdir_all),
    "guard_hsdir_non_auth": len(guard_hsdir_non_auth),
}))
"""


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
    print(f"FAIL check_tornet: {reason}")
    return 1


def main() -> int:
    client_name = f"poc-tornet-check-{os.getpid()}"
    started_client = False

    try:
        # Bring up tornet-init, authorities, and 15 relays.
        up_res = run(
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
        if up_res.returncode != 0:
            err = (up_res.stderr or up_res.stdout).strip()
            return fail(f"compose up failed (rc={up_res.returncode}): {err}")

        # Start a throwaway poc-base Tor client on poc_tornet mounting poc_tornet-conf.
        tor_cmd = (
            "cat > /tmp/torrc <<'EOF'\n"
            "%include /etc/poc/tornet/client.conf\n"
            "DataDirectory /var/lib/tor\n"
            "User debian-tor\n"
            "SocksPort 127.0.0.1:9050\n"
            "ControlPort 127.0.0.1:9051\n"
            "CookieAuthentication 1\n"
            "Log notice stdout\n"
            "EOF\n"
            "exec tor -f /tmp/torrc\n"
        )
        start_res = run(
            [
                "docker",
                "run",
                "-d",
                "--pull=never",
                "--name",
                client_name,
                "--network",
                "poc_tornet",
                "-v",
                "poc_tornet-conf:/etc/poc/tornet:ro",
                "poc-base",
                "sh",
                "-c",
                tor_cmd,
            ],
            timeout=60,
        )
        if start_res.returncode != 0:
            err = (start_res.stderr or start_res.stdout).strip()
            return fail(f"failed to start throwaway client (rc={start_res.returncode}): {err}")
        started_client = True

        t0 = time.monotonic()
        deadline = t0 + TIMEOUT_S

        # (a) Wait for client to reach Bootstrapped 100% within 600 s.
        bootstrapped_s: float | None = None
        last_logs = ""
        while time.monotonic() < deadline:
            state_res = run(
                ["docker", "inspect", "-f", "{{.State.Running}}", client_name],
                timeout=15,
            )
            logs_res = run(["docker", "logs", client_name], timeout=15)
            last_logs = (logs_res.stdout + "\n" + logs_res.stderr).strip()

            if "Bootstrapped 100%" in last_logs:
                bootstrapped_s = time.monotonic() - t0
                break

            if state_res.returncode != 0 or state_res.stdout.strip() != "true":
                tail = "\n".join(last_logs.splitlines()[-20:])
                return fail(f"(a) throwaway client exited before bootstrap: {tail}")

            time.sleep(2)

        if bootstrapped_s is None:
            tail = "\n".join(last_logs.splitlines()[-20:])
            return fail(f"(a) client did not reach Bootstrapped 100% within {TIMEOUT_S}s; tail:\n{tail}")

        print(
            f"[check_tornet] client Bootstrapped 100% in {bootstrapped_s:.1f}s",
            file=sys.stderr,
        )

        # (b) Via stem GETINFO ns/all, at least 15 relays have both Guard and HSDir flags.
        last_ns_info: dict[str, int] | None = None
        last_ns_err = ""
        while time.monotonic() < deadline:
            ns_res = run(
                [
                    "docker",
                    "exec",
                    client_name,
                    "python3",
                    "-c",
                    STEM_NS_SCRIPT,
                ],
                timeout=30,
            )
            if ns_res.returncode == 0:
                try:
                    info = json.loads(ns_res.stdout.strip())
                    last_ns_info = info
                    if info.get("guard_hsdir_non_auth", 0) >= MIN_GUARD_HSDIR_RELAYS:
                        break
                except json.JSONDecodeError as exc:
                    last_ns_err = f"invalid JSON from stem check: {exc}: {ns_res.stdout!r}"
            else:
                last_ns_err = (ns_res.stderr or ns_res.stdout).strip()

            time.sleep(5)

        if not last_ns_info or last_ns_info.get("guard_hsdir_non_auth", 0) < MIN_GUARD_HSDIR_RELAYS:
            return fail(
                f"(b) expected >= {MIN_GUARD_HSDIR_RELAYS} Guard+HSDir relays via GETINFO ns/all; "
                f"got {last_ns_info} (last_err={last_ns_err!r})"
            )

        print(
            f"[check_tornet] consensus ns/all: total={last_ns_info['total_entries']} "
            f"guard+hsdir(non-auth)={last_ns_info['guard_hsdir_non_auth']} "
            f"guard+hsdir(all)={last_ns_info['guard_hsdir_all']}",
            file=sys.stderr,
        )

        # (c) curl -m 5 https://1.1.1.1 from the client exits non-zero.
        curl_res = run(
            [
                "docker",
                "exec",
                client_name,
                "curl",
                "-m",
                "5",
                "-sS",
                "https://1.1.1.1",
            ],
            timeout=20,
        )
        if curl_res.returncode == 0:
            return fail("(c) curl https://1.1.1.1 succeeded from client (must have no route out)")

    finally:
        if started_client:
            run(["docker", "rm", "-f", client_name], timeout=30)

    print("PASS check_tornet")
    return 0


if __name__ == "__main__":
    sys.exit(main())
