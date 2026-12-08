#!/usr/bin/env python3
"""Balancer container entrypoint: prepares tmpfs, persistent dirs, SSH host key, torrc, then execs supervisord."""

from __future__ import annotations

import grp
import os
import pwd
import shutil
import subprocess
from pathlib import Path

RUN_OB = Path("/run/ob")
RUN_SSHD = Path("/run/sshd")
PERSIST = Path("/var/lib/poc")

TORRC_TMPL = Path("/etc/poc/balancer/torrc.tmpl")
TORRC_OUT = RUN_OB / "torrc"
SUPERVISORD_CONF = Path("/etc/poc/balancer/supervisord.conf")

PERSIST_SSH_KEY = PERSIST / "ssh" / "ssh_host_ed25519_key"
PERSIST_SSH_PUB = PERSIST / "ssh" / "ssh_host_ed25519_key.pub"
LEGACY_SSH_KEY = PERSIST / "tor-admin" / "ssh_host_ed25519_key"
LEGACY_SSH_PUB = PERSIST / "tor-admin" / "ssh_host_ed25519_key.pub"


def ensure_dir(path: Path, uid: int, gid: int, mode: int, *, recreate_if_bad: bool = False) -> None:
    """Create/open *path* strictly without following symlinks on any component (C5-M1 / C6-L2)."""
    import errno as _errno
    import sys as _sys

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow
    parts = path.parts
    if not parts or parts[0] != "/":
        raise ValueError(f"ensure_dir requires an absolute path: {path}")
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for idx, part in enumerate(parts[1:]):
            is_last = idx == len(parts) - 2
            try:
                os.mkdir(part, mode if is_last else 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if is_last and recreate_if_bad and exc.errno in (_errno.ELOOP, _errno.ENOTDIR):
                    print(f"SECURITY WARNING: unlinking non-directory/symlink at {path}", file=_sys.stderr)
                    os.unlink(part, dir_fd=cur_fd)
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
        os.fchown(cur_fd, uid, gid)
        os.fchmod(cur_fd, mode)
    finally:
        os.close(cur_fd)


def chown_tree(root: Path, uid: int, gid: int, dir_mode: int, file_mode: int) -> None:
    """Recursively chown/chmod *root* strictly via O_NOFOLLOW|O_NONBLOCK fds (C5-L2)."""
    import stat as _stat

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    rfd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY | nofollow)
    try:
        os.fchown(rfd, uid, gid)
        os.fchmod(rfd, dir_mode)
    finally:
        os.close(rfd)
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        try:
            dfd = os.open(dirpath, os.O_RDONLY | os.O_DIRECTORY | nofollow)
        except OSError:
            continue
        try:
            os.fchown(dfd, uid, gid)
            os.fchmod(dfd, dir_mode)
            for name in filenames:
                try:
                    ffd = os.open(name, os.O_RDONLY | nofollow | nonblock, dir_fd=dfd)
                except OSError:
                    continue
                try:
                    fst = os.fstat(ffd)
                    if _stat.S_ISREG(fst.st_mode) and fst.st_nlink == 1:
                        os.fchown(ffd, uid, gid)
                        os.fchmod(ffd, file_mode)
                finally:
                    os.close(ffd)
        finally:
            os.close(dfd)


def ensure_file(path: Path, uid: int, gid: int, mode: int, initial: str = "") -> None:
    if not path.exists():
        path.write_text(initial, encoding="utf-8")
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def ensure_ssh_host_key() -> None:
    """Keep the onion sshd host key isolated inside root-owned /var/lib/poc/ssh/ (N15 / N-2)."""
    import stat as _stat

    ensure_dir(PERSIST / "ssh", 0, 0, 0o755)
    # Safe one-time migration from legacy path only if regular, non-symlink, and root-owned.
    if not PERSIST_SSH_KEY.exists() and LEGACY_SSH_KEY.exists():
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            lfd = os.open(str(LEGACY_SSH_KEY), os.O_RDONLY | nofollow)
            try:
                lst = os.fstat(lfd)
                if _stat.S_ISREG(lst.st_mode) and lst.st_uid == 0:
                    data = os.fdopen(lfd, "rb").read()
                    lfd = -1
                    fd_out = os.open(str(PERSIST_SSH_KEY), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
                    with os.fdopen(fd_out, "wb") as out_fh:
                        out_fh.write(data)
            finally:
                if lfd >= 0:
                    os.close(lfd)
            if LEGACY_SSH_PUB.exists() and not PERSIST_SSH_PUB.exists():
                pfd = os.open(str(LEGACY_SSH_PUB), os.O_RDONLY | nofollow)
                try:
                    pst = os.fstat(pfd)
                    if _stat.S_ISREG(pst.st_mode) and pst.st_uid == 0:
                        pdata = os.fdopen(pfd, "rb").read()
                        pfd = -1
                        fd_pout = os.open(str(PERSIST_SSH_PUB), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o644)
                        with os.fdopen(fd_pout, "wb") as out_fh:
                            out_fh.write(pdata)
                finally:
                    if pfd >= 0:
                        os.close(pfd)
        except OSError:
            pass
    if not PERSIST_SSH_KEY.exists():
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(PERSIST_SSH_KEY),
            ],
            check=True,
        )
    os.chown(PERSIST_SSH_KEY, 0, 0)
    os.chmod(PERSIST_SSH_KEY, 0o600)
    if PERSIST_SSH_PUB.exists():
        os.chown(PERSIST_SSH_PUB, 0, 0)
        os.chmod(PERSIST_SSH_PUB, 0o644)


def main() -> None:
    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid

    # Tmpfs root (root-only 0755) and dedicated debian-tor authcookie dir (C5-M2 / C5-L3).
    ensure_dir(RUN_OB, 0, 0, 0o755)
    ensure_dir(RUN_OB / "tor-auth", tor_uid, tor_gid, 0o700)
    ensure_dir(RUN_SSHD, 0, 0, 0o755)

    # Persistent directories.
    ensure_dir(PERSIST, 0, 0, 0o755)
    ensure_dir(PERSIST / "tor-data", tor_uid, tor_gid, 0o700)
    ensure_dir(PERSIST / "admin-onion", tor_uid, tor_gid, 0o700)
    ensure_dir(PERSIST / "admin-onion" / "authorized_clients", tor_uid, tor_gid, 0o700, recreate_if_bad=True)
    ensure_dir(PERSIST / "health-client-auth", tor_uid, tor_gid, 0o700)
    ensure_dir(PERSIST / "ssh", 0, 0, 0o755)
    ensure_dir(PERSIST / "tor-admin", 0, 0, 0o700)

    # Ensure tor-owned trees remain readable by debian-tor even after docker cp provisioning.
    chown_tree(PERSIST / "tor-data", tor_uid, tor_gid, 0o700, 0o600)
    chown_tree(PERSIST / "admin-onion", tor_uid, tor_gid, 0o700, 0o600)
    chown_tree(PERSIST / "health-client-auth", tor_uid, tor_gid, 0o700, 0o600)

    # Pre-create tmpfs logs; persist dropped.json on disk so guard drops survive reboots (H3).
    ensure_file(RUN_OB / "tor.log", tor_uid, tor_gid, 0o640)
    ensure_file(RUN_OB / "guard.log", 0, 0, 0o640)
    ensure_file(RUN_OB / "onionbalance.log", 0, 0, 0o640)
    ensure_file(PERSIST / "dropped.json", 0, 0, 0o644, initial="[]\n")

    # Persist / restore per-balancer SSH host key.
    ensure_ssh_host_key()

    # Render torrc into tmpfs.
    torrc_text = TORRC_TMPL.read_text(encoding="utf-8")
    TORRC_OUT.write_text(torrc_text, encoding="utf-8")
    os.chown(TORRC_OUT, 0, tor_gid)
    os.chmod(TORRC_OUT, 0o640)

    os.execvp("supervisord", ["supervisord", "-n", "-c", str(SUPERVISORD_CONF)])


if __name__ == "__main__":
    main()
