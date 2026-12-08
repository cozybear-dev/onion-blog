#!/usr/bin/env python3
"""Reader container entrypoint: prepares /run/reader tmpfs dirs and execs Tor."""

from __future__ import annotations

import grp
import os
import pwd
import time
from pathlib import Path

RUN_DIR = Path("/run/reader")
HOME_DIR = Path("/home/reader")
CLIENT_CONF = Path("/etc/poc/tornet/client.conf")
TORRC = Path("/etc/poc/reader/torrc")


def ensure_dir(path: Path, uid: int, gid: int, mode: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def ensure_file(path: Path, uid: int, gid: int, mode: int) -> None:
    if not path.exists():
        path.write_text("", encoding="utf-8")
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def main() -> None:
    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid

    ensure_dir(RUN_DIR, 0, tor_gid, 0o1775)
    ensure_dir(RUN_DIR / "tor-data", tor_uid, tor_gid, 0o700)
    ensure_file(RUN_DIR / "tor.log", tor_uid, tor_gid, 0o640)
    ensure_dir(HOME_DIR, 0, 0, 0o755)

    deadline = time.monotonic() + 60.0
    while not CLIENT_CONF.is_file() and time.monotonic() < deadline:
        time.sleep(0.5)

    os.execvp("/usr/bin/tor", ["/usr/bin/tor", "-f", str(TORRC)])


if __name__ == "__main__":
    main()
