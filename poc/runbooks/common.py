"""Shared host-side subprocess and container-piping helpers (stdlib only)."""

from __future__ import annotations

import base64
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
POC_DIR = REPO_ROOT / "poc"
LIB_DIR = POC_DIR / "lib"
COMPOSE_FILE = POC_DIR / "compose.yaml"

FRONTS: tuple[str, ...] = ("front1", "front2", "front3", "front4")
ALL_MACHINES: tuple[str, ...] = (*FRONTS, "balancer")

# Ensure stdlib-only pocblog modules are importable from host runbooks.
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))


def sh(
    *args: str,
    input: bytes | None = None,
    check: bool = True,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
) -> bytes:
    """Run a host command and return its stdout bytes."""
    proc = subprocess.run(
        list(args),
        input=input,
        capture_output=True,
        check=False,
        env=env,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        detail = err or out
        raise subprocess.CalledProcessError(
            proc.returncode,
            list(args),
            output=proc.stdout,
            stderr=detail.encode("utf-8", errors="replace"),
        )
    return proc.stdout


def _compose_prefix(profiles: tuple[str, ...] = ()) -> list[str]:
    cmd = ["docker", "compose", "-f", str(COMPOSE_FILE)]
    for prof in profiles:
        cmd.extend(["--profile", prof])
    return cmd


def _profiles_for_service(service: str) -> tuple[str, ...]:
    if service == "balancer-b":
        return ("move",)
    if service == "flood":
        return ("flood",)
    if service == "rogue":
        return ("rogue",)
    return ()


def compose(
    *args: str,
    profiles: tuple[str, ...] = (),
    input: bytes | None = None,
    check: bool = True,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
) -> bytes:
    """Run `docker compose -f poc/compose.yaml ...`."""
    return sh(
        *_compose_prefix(profiles),
        *args,
        input=input,
        check=check,
        env=env,
        timeout=timeout,
    )


def dexec(
    service: str,
    cmd: list[str],
    input: bytes | None = None,
    *,
    check: bool = True,
    timeout: float | None = None,
) -> bytes:
    """Execute *cmd* non-interactively inside compose *service*."""
    profiles = _profiles_for_service(service)
    return sh(
        *_compose_prefix(profiles),
        "exec",
        "-T",
        service,
        *cmd,
        input=input,
        check=check,
        timeout=timeout,
    )


def pipe(
    src: str,
    src_cmd: list[str],
    dst: str,
    dst_cmd: list[str],
    *,
    timeout: float | None = None,
) -> None:
    """Pipe stdout of *src_cmd* in *src* into stdin of *dst_cmd* in *dst*."""
    data = dexec(src, src_cmd, timeout=timeout)
    dexec(dst, dst_cmd, input=data, timeout=timeout)


def op_ssh(
    target: str,
    remote_cmd: str,
    *,
    user: str | None = None,
    input: bytes | None = None,
    check: bool = True,
    timeout: float | None = 60,
) -> bytes:
    """Run an allowlisted forced-command *remote_cmd* on *target* via SSH from `op-admin` over Tor."""
    import re as _re

    if not isinstance(target, str) or not _re.fullmatch(r"[a-z][a-z0-9-]{0,31}", target):
        raise ValueError(f"REFUSED: unsafe SSH target name: {target!r}")
    if user is not None and (not isinstance(user, str) or not _re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user)):
        raise ValueError(f"REFUSED: unsafe SSH user name: {user!r}")
    dest = f"{user}@{target}" if user else target
    return dexec(
        "op-admin",
        [
            "ssh",
            "-F",
            "/home/op/ssh/config",
            "-o",
            "BatchMode=yes",
            "--",
            dest,
            remote_cmd,
        ],
        input=input,
        check=check,
        timeout=timeout,
    )


def wait_until(
    pred: Callable[[], bool],
    timeout_s: float,
    interval_s: float = 5,
) -> bool:
    """Poll *pred* every *interval_s* seconds until truthy or *timeout_s* expires."""
    deadline = time.monotonic() + timeout_s
    while True:
        if pred():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(interval_s, remaining))
