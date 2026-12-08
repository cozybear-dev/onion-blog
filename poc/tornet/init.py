#!/usr/bin/env python3
"""One-shot initializer for the private Tor network authorities and client.conf."""

from __future__ import annotations

import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CONF_DIR = Path(os.environ.get("TORNET_CONF_DIR", "/etc/poc/tornet"))
COMMON_TEMPLATE = Path("/opt/tornet/torrc-client-common")

AUTHORITIES: list[tuple[str, str]] = [
    ("auth1", "172.30.0.11"),
    ("auth2", "172.30.0.12"),
    ("auth3", "172.30.0.13"),
]

OR_PORT = 5000
DIR_PORT = 7000


def chown_recursive(path: Path, uid: int, gid: int) -> None:
    os.chown(path, uid, gid)
    for root, dirs, files in os.walk(path):
        root_p = Path(root)
        for d in dirs:
            os.chown(root_p / d, uid, gid)
        for f in files:
            os.chown(root_p / f, uid, gid)


def parse_v3ident(cert_path: Path) -> str:
    for line in cert_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("fingerprint "):
            fp = line.split(None, 1)[1].strip().upper()
            if re.fullmatch(r"[0-9A-F]{40}", fp):
                return fp
    raise RuntimeError(f"Could not extract v3ident fingerprint from {cert_path}")


def parse_rsa_fingerprint(fp_path: Path) -> str:
    content = fp_path.read_text(encoding="utf-8").strip()
    parts = content.split()
    if len(parts) < 2:
        raise RuntimeError(f"Unexpected fingerprint file content in {fp_path}: {content!r}")
    fp = "".join(parts[1:]).upper()
    if not re.fullmatch(r"[0-9A-F]{40}", fp):
        raise RuntimeError(f"Invalid RSA fingerprint in {fp_path}: {fp!r}")
    return fp


def generate_authority(name: str, ip: str, uid: int, gid: int) -> tuple[str, str]:
    auth_dir = CONF_DIR / name
    keys_dir = auth_dir / "keys"

    if auth_dir.exists():
        shutil.rmtree(auth_dir)

    auth_dir.mkdir(parents=True, mode=0o700)
    keys_dir.mkdir(parents=True, mode=0o700)
    os.chmod(auth_dir, 0o700)
    os.chmod(keys_dir, 0o700)

    id_key = keys_dir / "authority_identity_key"
    sign_key = keys_dir / "authority_signing_key"
    cert = keys_dir / "authority_certificate"

    gencert_cmd = [
        "tor-gencert",
        "--create-identity-key",
        "--passphrase-fd",
        "0",
        "-m",
        "12",
        "-a",
        f"{ip}:{DIR_PORT}",
        "-i",
        str(id_key),
        "-s",
        str(sign_key),
        "-c",
        str(cert),
    ]
    res = subprocess.run(
        gencert_cmd,
        input=b"\n",
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"tor-gencert failed for {name} (rc={res.returncode}): "
            f"{res.stderr.decode(errors='replace')}"
        )

    v3ident = parse_v3ident(cert)

    with tempfile.NamedTemporaryFile("w", prefix=f"init-{name}-", suffix=".torrc", delete=False) as tf:
        tf.write(
            "\n".join(
                [
                    "TestingTorNetwork 1",
                    f"DataDirectory {auth_dir}",
                    f"Nickname {name}",
                    f"ORPort {OR_PORT}",
                    f"Address {ip}",
                    "ExitRelay 0",
                    "ContactInfo auth@poc.invalid",
                    "DirAuthority x orport=1 127.0.0.1:1 ffffffffffffffffffffffffffffffffffffffff",
                    "",
                ]
            )
        )
        tmp_torrc = Path(tf.name)

    try:
        fp_res = subprocess.run(
            ["tor", "--list-fingerprint", "-f", str(tmp_torrc)],
            capture_output=True,
            text=True,
            check=False,
        )
        if fp_res.returncode != 0:
            raise RuntimeError(
                f"tor --list-fingerprint failed for {name} (rc={fp_res.returncode}): "
                f"{fp_res.stderr or fp_res.stdout}"
            )
    finally:
        tmp_torrc.unlink(missing_ok=True)

    rsa_fp = parse_rsa_fingerprint(auth_dir / "fingerprint")

    lock_file = auth_dir / "lock"
    lock_file.unlink(missing_ok=True)

    chown_recursive(auth_dir, uid, gid)
    os.chmod(auth_dir, 0o700)
    os.chmod(keys_dir, 0o700)

    print(f"[tornet-init] generated {name} ({ip}): v3ident={v3ident} rsa={rsa_fp}", flush=True)
    return v3ident, rsa_fp


def verify_client_conf(conf_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="tornet-verify-") as tmpdir:
        data_dir = Path(tmpdir) / "data"
        data_dir.mkdir(mode=0o700)
        torrc = Path(tmpdir) / "client.torrc"
        torrc.write_text(
            f"%include {conf_path}\n"
            f"DataDirectory {data_dir}\n"
            "SocksPort 127.0.0.1:9050\n",
            encoding="utf-8",
        )
        res = subprocess.run(
            ["tor", "--verify-config", "-f", str(torrc)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"tor --verify-config failed on {conf_path}: {res.stderr or res.stdout}"
            )


def main() -> int:
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CONF_DIR, 0o755)

    client_conf = CONF_DIR / "client.conf"
    if client_conf.is_file() and client_conf.stat().st_size > 0:
        print(f"[tornet-init] {client_conf} already exists; nothing to do.", flush=True)
        return 0

    pw = pwd.getpwnam("debian-tor")
    uid, gid = pw.pw_uid, pw.pw_gid

    common_text = COMMON_TEMPLATE.read_text(encoding="utf-8").strip()
    lines = [common_text]

    for name, ip in AUTHORITIES:
        v3ident, rsa_fp = generate_authority(name, ip, uid, gid)
        lines.append(
            f"DirAuthority {name} orport={OR_PORT} no-v2 v3ident={v3ident} {ip}:{DIR_PORT} {rsa_fp}"
        )

    tmp_conf = CONF_DIR / "client.conf.tmp"
    tmp_conf.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(tmp_conf, 0o644)

    verify_client_conf(tmp_conf)
    os.replace(tmp_conf, client_conf)
    os.chmod(client_conf, 0o644)

    print(f"[tornet-init] wrote and verified {client_conf}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
