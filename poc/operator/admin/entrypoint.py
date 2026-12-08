#!/usr/bin/env python3
"""op-admin entrypoint: prepares tmpfs and /home/op dirs with Tor-compatible perms, then execs supervisord."""

from __future__ import annotations

import grp
import os
import pwd
from pathlib import Path

RUN_DIR = Path("/run/op-admin")
HOME_OP = Path("/home/op")
SUPERVISORD_CONF = Path("/etc/poc/op-admin/supervisord.conf")


def ensure_dir(path: Path, uid: int, gid: int, mode: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def ensure_file(path: Path, uid: int, gid: int, mode: int) -> None:
    if not path.exists():
        path.write_text("", encoding="utf-8")
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def chown_tree(root: Path, uid: int, gid: int, dir_mode: int, file_mode: int) -> None:
    os.chown(root, uid, gid)
    os.chmod(root, dir_mode)
    for dirpath, _dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        os.chown(d, uid, gid)
        os.chmod(d, dir_mode)
        for name in filenames:
            f = d / name
            if not f.is_symlink():
                os.chown(f, uid, gid)
                os.chmod(f, file_mode)


def main() -> None:
    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid

    ensure_dir(RUN_DIR, 0, tor_gid, 0o1775)
    ensure_dir(RUN_DIR / "tor-data", tor_uid, tor_gid, 0o700)
    ensure_file(RUN_DIR / "tor.log", tor_uid, tor_gid, 0o640)

    ensure_dir(HOME_OP, 0, 0, 0o755)
    ensure_dir(HOME_OP / "ssh", 0, 0, 0o700)
    ensure_dir(HOME_OP / "state", 0, 0, 0o755)
    ensure_dir(HOME_OP / "auth", tor_uid, tor_gid, 0o700)
    chown_tree(HOME_OP / "auth", tor_uid, tor_gid, 0o700, 0o600)

    os.execvp("supervisord", ["supervisord", "-n", "-c", str(SUPERVISORD_CONF)])


if __name__ == "__main__":
    main()
