#!/usr/bin/env python3
"""Entrypoint for private Tor network authorities and relays."""

from __future__ import annotations

import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

CONF_DIR = Path(os.environ.get("TORNET_CONF_DIR", "/etc/poc/tornet"))
DATA_DIR = Path("/var/lib/tor")
RUNTIME_TORRC = Path("/run/torrc")
TEMPLATES_DIR = Path("/opt/tornet")


def chown_recursive(path: Path, uid: int, gid: int) -> None:
    os.chown(path, uid, gid)
    for root, dirs, files in os.walk(path):
        root_p = Path(root)
        for d in dirs:
            os.chown(root_p / d, uid, gid)
        for f in files:
            os.chown(root_p / f, uid, gid)


def detect_tornet_ipv4(prefix: str = "172.30.") -> str:
    res = subprocess.run(
        ["ip", "-4", "-o", "addr", "show"],
        capture_output=True,
        text=True,
        check=True,
    )
    fallback: str | None = None
    for line in res.stdout.splitlines():
        m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", line)
        if not m:
            continue
        ip = m.group(1)
        if ip.startswith(prefix):
            return ip
        if not ip.startswith("127.") and fallback is None:
            fallback = ip
    if fallback is not None:
        return fallback
    raise RuntimeError(f"Could not determine container IPv4 address from:\n{res.stdout}")


def derive_relay_nickname() -> str:
    host = socket.gethostname()
    alnum = re.sub(r"[^A-Za-z0-9]", "", host)
    if not alnum:
        alnum = "node"
    # Tor nicknames must be 1..19 ASCII alphanumeric characters.
    return f"relay{alnum}"[:19]


def prepare_data_dir(uid: int, gid: int) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(DATA_DIR, uid, gid)
    os.chmod(DATA_DIR, 0o700)


def copy_authority_keys(nickname: str, uid: int, gid: int) -> None:
    src_keys = CONF_DIR / nickname / "keys"
    if not src_keys.is_dir():
        raise RuntimeError(f"Authority keys directory missing: {src_keys}")

    dst_keys = DATA_DIR / "keys"
    if dst_keys.exists():
        shutil.rmtree(dst_keys)
    shutil.copytree(src_keys, dst_keys)

    chown_recursive(dst_keys, uid, gid)
    os.chmod(dst_keys, 0o700)
    for item in dst_keys.iterdir():
        if item.is_file():
            os.chmod(item, 0o600)


def main() -> int:
    role = os.environ.get("ROLE", "").strip().lower()
    if role not in {"authority", "relay"}:
        raise RuntimeError(f"ROLE env var must be 'authority' or 'relay', got {role!r}")

    client_conf = CONF_DIR / "client.conf"
    if not client_conf.is_file():
        raise RuntimeError(f"Missing {client_conf}; did tornet-init run?")

    pw = pwd.getpwnam("debian-tor")
    uid, gid = pw.pw_uid, pw.pw_gid
    prepare_data_dir(uid, gid)

    address = os.environ.get("TOR_ADDRESS", "").strip() or detect_tornet_ipv4()

    if role == "authority":
        nickname = os.environ.get("TOR_NICKNAME", "").strip() or re.sub(
            r"[^A-Za-z0-9]", "", socket.gethostname()
        )[:19]
        if not re.fullmatch(r"[A-Za-z0-9]{1,19}", nickname):
            raise RuntimeError(f"Invalid authority nickname: {nickname!r}")
        copy_authority_keys(nickname, uid, gid)
        template_path = TEMPLATES_DIR / "torrc-authority.tmpl"
    else:
        nickname = os.environ.get("TOR_NICKNAME", "").strip() or derive_relay_nickname()
        if not re.fullmatch(r"[A-Za-z0-9]{1,19}", nickname):
            raise RuntimeError(f"Invalid relay nickname: {nickname!r}")
        template_path = TEMPLATES_DIR / "torrc-relay.tmpl"

    rendered = template_path.read_text(encoding="utf-8").format(
        nickname=nickname,
        address=address,
    )
    RUNTIME_TORRC.write_text(rendered, encoding="utf-8")
    os.chmod(RUNTIME_TORRC, 0o644)

    print(
        f"[tornet] starting {role} nickname={nickname} address={address}",
        flush=True,
    )
    os.execvp("tor", ["tor", "-f", str(RUNTIME_TORRC)])
    return 0


if __name__ == "__main__":
    sys.exit(main())
