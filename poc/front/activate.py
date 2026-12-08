#!/usr/bin/env python3
"""Front bundle processor and slot-based activator."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import sys
import time

from pocblog.bundle import activate_due, process_inbox
from pocblog.thresholds import SLOT_SECONDS_POC


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_slot_iso(now: float, slot_seconds: int) -> str:
    slot_ts = (int(now) // max(1, slot_seconds)) * max(1, slot_seconds)
    return datetime.fromtimestamp(slot_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_line(log_path: Path, message: str, *, ts: str | None = None) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(f"{ts or utc_now_iso()} {message}\n")
        fh.flush()


def run_once(
    inbox: Path,
    state_dir: Path,
    keyring: Path,
    slot_seconds: int,
    log_path: Path,
) -> None:
    now = time.time()
    if keyring.is_file():
        staged = process_inbox(inbox, state_dir, keyring, now, slot_seconds=slot_seconds)
        if staged:
            # C9-L7: quantize staged event timestamp to slot boundary (never log exact upload second).
            log_line(log_path, f"event=staged versions={staged}", ts=utc_slot_iso(now, slot_seconds))
    else:
        log_line(log_path, f"event=missing_keyring path={keyring}")
    activated = activate_due(state_dir, now, slot_seconds)
    if activated is not None:
        log_line(log_path, f"event=activated version={activated}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify staged bundles and activate on slot boundaries")
    parser.add_argument("--once", action="store_true", help="Run one cycle and exit")
    parser.add_argument("--inbox", type=Path, default=Path("/srv/inbox-chroot/upload"))
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/poc/site"))
    parser.add_argument("--keyring", type=Path, default=Path("/var/lib/poc/content.gpg"))
    parser.add_argument("--slot-seconds", type=int, default=SLOT_SECONDS_POC)
    parser.add_argument("--interval", type=float, default=15.0)
    parser.add_argument("--log", type=Path, default=Path("/run/onion/activate.log"))
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    while True:
        try:
            run_once(
                inbox=args.inbox,
                state_dir=args.state_dir,
                keyring=args.keyring,
                slot_seconds=args.slot_seconds,
                log_path=args.log,
            )
        except Exception as exc:
            log_line(args.log, f"event=error detail={exc}")
        if args.once:
            return 0
        time.sleep(max(1.0, args.interval))


if __name__ == "__main__":
    sys.exit(main())
