"""Symlink-safe filesystem helpers for reading Tor-managed files as root (C6-M1)."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

V3_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")


def read_onion_hostname_safe(
    hostname_path: Path,
    *,
    require_root_grandparent: bool = True,
) -> str:
    """Safely read a Tor v3 onion `hostname` file without following symlinks on any component.

    Walks from `/` using `O_DIRECTORY | O_NOFOLLOW` for every directory component, enforces
    `st_uid == 0` on the grandparent directory (e.g. `/run/onion`) when running as root and
    *require_root_grandparent* is True, opens the leaf with
    `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`, requires a regular file (`S_ISREG`) with
    `0 < st_size <= 64`, reads at most 64 bytes, and returns the lowercased value ONLY if it
    strictly matches `^[a-z2-7]{56}\\.onion$`. Returns `""` on any error or mismatch.
    """
    parts = hostname_path.parts
    if len(parts) < 3 or parts[0] != "/":
        return ""

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow

    cur_fd = -1
    leaf_fd = -1
    try:
        cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        dir_parts = parts[1:-1]
        grandparent_idx = len(dir_parts) - 2
        check_root = require_root_grandparent and os.geteuid() == 0
        for idx, comp in enumerate(dir_parts):
            next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            if check_root and idx == grandparent_idx:
                gst = os.fstat(cur_fd)
                if not stat.S_ISDIR(gst.st_mode) or gst.st_uid != 0:
                    return ""

        leaf_fd = os.open(parts[-1], os.O_RDONLY | nofollow | nonblock, dir_fd=cur_fd)
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 64:
            return ""
        raw = os.read(leaf_fd, 65)
        if len(raw) > 64:
            return ""
    except OSError:
        return ""
    finally:
        if leaf_fd >= 0:
            try:
                os.close(leaf_fd)
            except OSError:
                pass
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass

    try:
        val = raw.decode("ascii").strip().lower()
    except UnicodeDecodeError:
        return ""
    return val if V3_ONION_RE.fullmatch(val) else ""
