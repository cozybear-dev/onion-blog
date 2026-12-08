#!/usr/bin/env python3
"""Fresh-reader reachability and latency measurement CLI over isolated Tor circuits."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time

from pocblog.stats import Attempt, summarize

DEFAULT_SOCKS_PORTS = (9050, 9051, 9052, 9053)
DEFAULT_CONTROL_PORT = 9059
_LABEL_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*:\s+(.+)$")


def make_isolation_creds(n: int) -> list[tuple[str, str]]:
    """Generate *n* unique (username, password) pairs for Tor SOCKS5 stream isolation."""
    if n < 0:
        raise ValueError(f"n must be non-negative, got {n}")
    run_id = secrets.token_hex(6)
    return [(f"r{run_id}_{i}", secrets.token_hex(8)) for i in range(n)]


def load_markers(path: str | Path) -> list[str]:
    """Load marker substrings from *path* (supports `queue: <text>` / `captcha: <text>` lines)."""
    markers: list[str] = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _LABEL_PREFIX_RE.match(line)
        marker = match.group(1).strip() if match else line
        if marker:
            markers.append(marker)
    return markers


def body_matches_markers(body: str, markers: Sequence[str]) -> bool:
    """Return True iff *body* contains at least one non-empty marker from *markers*."""
    if not body or not markers:
        return False
    return any(bool(m) and (m in body) for m in markers)


def _normalize_target(target: str) -> str:
    clean = target.strip().lower()
    if clean.startswith("http://"):
        clean = clean[len("http://") :]
    elif clean.startswith("https://"):
        clean = clean[len("https://") :]
    clean = clean.split("/", 1)[0]
    return clean


def _send_newnym(control_port: int) -> None:
    try:
        from stem import Signal
        from stem.control import Controller

        with Controller.from_port(address="127.0.0.1", port=control_port) as ctrl:
            ctrl.authenticate()
            ctrl.signal(Signal.NEWNYM)
    except Exception:
        # Best-effort cache/circuit reset; never abort a measurement run.
        pass


def _run_attempt(
    url: str,
    port: int,
    user: str,
    password: str,
    timeout: float,
    markers: Sequence[str],
) -> Attempt:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [
                "curl",
                "-sS",
                "-A",
                "Mozilla/5.0",
                "--max-time",
                f"{timeout:g}",
                "--connect-timeout",
                f"{timeout:g}",
                "--socks5-hostname",
                f"{user}:{password}@127.0.0.1:{port}",
                url,
            ],
            capture_output=True,
            timeout=timeout + 10.0,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return Attempt(ok=False, seconds=None)

    elapsed = time.monotonic() - t0
    if proc.returncode != 0 or elapsed > timeout:
        return Attempt(ok=False, seconds=None)

    body = proc.stdout.decode("utf-8", errors="replace")
    if body_matches_markers(body, markers):
        return Attempt(ok=True, seconds=elapsed)
    return Attempt(ok=False, seconds=None)


def _parse_ports(spec: str) -> list[int]:
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            ports.extend(range(int(lo_s), int(hi_s) + 1))
        else:
            ports.append(int(part))
    if not ports:
        raise ValueError(f"no valid ports in {spec!r}")
    return ports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure fresh-reader onion reachability and latency."
    )
    parser.add_argument("--target", required=True, help="Target .onion address")
    parser.add_argument("--path", default="/", help="HTTP request path (default: /)")
    parser.add_argument("--attempts", type=int, default=50, help="Number of attempts")
    parser.add_argument("--concurrency", type=int, default=5, help="Concurrent workers")
    parser.add_argument("--timeout", type=float, default=60.0, help="Per-attempt timeout in seconds")
    parser.add_argument(
        "--markers",
        default="/opt/markers.txt",
        help="Path to markers file (default: /opt/markers.txt)",
    )
    parser.add_argument(
        "--newnym-every",
        type=int,
        default=10,
        help="Send SIGNAL NEWNYM every N attempts (0 disables; default: 10)",
    )
    parser.add_argument(
        "--control-port",
        type=int,
        default=DEFAULT_CONTROL_PORT,
        help=f"Tor ControlPort (default: {DEFAULT_CONTROL_PORT})",
    )
    parser.add_argument(
        "--socks-ports",
        default=",".join(str(p) for p in DEFAULT_SOCKS_PORTS),
        help="Comma-separated or range list of Tor SocksPorts (default: 9050,9051,9052,9053)",
    )
    args = parser.parse_args(argv)

    if args.attempts < 0:
        parser.error("--attempts must be >= 0")
    if args.concurrency < 1:
        parser.error("--concurrency must be >= 1")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")

    target = _normalize_target(args.target)
    req_path = args.path if args.path.startswith("/") else f"/{args.path}"
    url = f"http://{target}{req_path}"
    markers = load_markers(args.markers)
    ports = _parse_ports(args.socks_ports)
    creds = make_isolation_creds(args.attempts)

    newnym_lock = threading.Lock()
    started_count = 0

    def worker(idx: int) -> Attempt:
        nonlocal started_count
        if args.newnym_every > 0:
            trigger = False
            with newnym_lock:
                started_count += 1
                if started_count > 1 and (started_count - 1) % args.newnym_every == 0:
                    trigger = True
            if trigger:
                _send_newnym(args.control_port)
        user, password = creds[idx]
        port = ports[idx % len(ports)]
        return _run_attempt(url, port, user, password, args.timeout, markers)

    results: list[Attempt] = []
    if args.attempts > 0:
        with ThreadPoolExecutor(max_workers=min(args.concurrency, args.attempts)) as pool:
            futures = [pool.submit(worker, i) for i in range(args.attempts)]
            for fut in as_completed(futures):
                results.append(fut.result())

    summary = summarize(results)
    print(json.dumps(summary.to_dict()), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
