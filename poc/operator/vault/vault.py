#!/usr/bin/env python3
"""Offline operator vault CLI (`op-vault`): identity GPG key and Onionbalance v3 master/backup keys."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from stem.descriptor.hidden_service import HiddenServiceDescriptorV3

from pocblog.statement import Statement, render_statement

VAULT_HOME = Path("/home/op")
DEFAULT_GNUPGHOME = VAULT_HOME / ".gnupg"
DEFAULT_UID = "PoC Identity <identity@invalid>"
MASTER_KEY_PATH = VAULT_HOME / "master.key"
BACKUP_KEY_PATH = VAULT_HOME / "backup.key"
IDENTITY_FPR_PATH = VAULT_HOME / "identity.fpr"
COMPROMISED_KEYS_PATH = VAULT_HOME / "compromised_keys.json"
COMPROMISED_ARCHIVE_DIR = VAULT_HOME / "compromised"
STATEMENT_SERIAL_PATH = VAULT_HOME / "statement_serial"
DEFAULT_STATEMENT_VALID_DAYS = 90


def _resolve_gnupghome() -> Path:
    return Path(os.environ.get("GNUPGHOME", str(DEFAULT_GNUPGHOME)))


def _gpg_env() -> dict[str, str]:
    home = _resolve_gnupghome()
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    env = os.environ.copy()
    env["GNUPGHOME"] = str(home)
    return env


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _primary_secret_fpr(env: dict[str, str]) -> str | None:
    res = subprocess.run(
        ["gpg", "--batch", "--with-colons", "--list-secret-keys"],
        env=env,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    saw_sec = False
    for line in res.stdout.splitlines():
        fields = line.split(":")
        if not fields:
            continue
        if fields[0] == "sec":
            saw_sec = True
        elif saw_sec and fields[0] == "fpr" and len(fields) > 9 and fields[9]:
            return fields[9]
    return None


def _get_identity_fpr(env: dict[str, str]) -> str | None:
    if IDENTITY_FPR_PATH.is_file():
        fpr = IDENTITY_FPR_PATH.read_text(encoding="utf-8").strip()
        if fpr:
            return fpr
    return _primary_secret_fpr(env)


def _utc_midnight_ts() -> int:
    now_dt = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return int(now_dt.timestamp())


def _key_creation_ts(env: dict[str, str], fpr: str | None = None) -> int:
    cmd = ["gpg", "--batch", "--with-colons", "--list-keys"]
    if fpr:
        cmd.append(fpr)
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        return 0
    latest = 0
    for line in res.stdout.splitlines():
        fields = line.split(":")
        if fields and fields[0] in {"pub", "sec"} and len(fields) > 5 and fields[5].isdigit():
            latest = max(latest, int(fields[5]))
    return latest


def _quantized_sig_time(env: dict[str, str], *fprs: str) -> str:
    """Return a day-quantized GPG --faked-system-time (C8-M3) >= key creation time(s)."""
    eff = _utc_midnight_ts()
    for f in fprs:
        if f:
            eff = max(eff, _key_creation_ts(env, f))
    return f"{eff}!"


def _ensure_identity_key(uid: str = DEFAULT_UID) -> str:
    env = _gpg_env()
    existing = _get_identity_fpr(env)
    if existing:
        if not IDENTITY_FPR_PATH.is_file():
            _atomic_write_bytes(IDENTITY_FPR_PATH, (existing + "\n").encode("ascii"), mode=0o644)
        return existing

    # C8-M3: quantize key creation timestamp to UTC midnight so keygen never leaks working hours.
    res = subprocess.run(
        [
            "gpg",
            "--batch",
            "--faked-system-time",
            f"{_utc_midnight_ts()}!",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            uid,
            "ed25519",
            "default",
            "never",
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise RuntimeError(f"gpg identity key generation failed: {detail}")

    fpr = _primary_secret_fpr(env)
    if not fpr:
        raise RuntimeError("gpg identity key generated, but fingerprint could not be read")
    _atomic_write_bytes(IDENTITY_FPR_PATH, (fpr + "\n").encode("ascii"), mode=0o644)
    return fpr


def _address_from_key_bytes(key_bytes: bytes) -> str:
    priv = serialization.load_pem_private_key(key_bytes, password=None)
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    addr = HiddenServiceDescriptorV3.address_from_identity_key(pub_raw)
    return addr if addr.endswith(".onion") else f"{addr}.onion"


def _generate_ob_master_key() -> tuple[bytes, str]:
    with tempfile.TemporaryDirectory(prefix="ob-key-") as tmp_dir:
        res = subprocess.run(
            [
                "onionbalance-config",
                "--hs-version",
                "v3",
                "--no-interactive",
                "--output",
                tmp_dir,
                "-n",
                "1",
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            raise RuntimeError(f"onionbalance-config failed: {detail}")
        key_files = sorted(Path(tmp_dir).glob("*.key"))
        if len(key_files) != 1:
            raise RuntimeError(f"expected 1 generated .key file, found {len(key_files)}")
        key_bytes = key_files[0].read_bytes()
        addr = _address_from_key_bytes(key_bytes)
        expected_addr = f"{key_files[0].stem}.onion"
        if addr != expected_addr:
            raise RuntimeError(f"derived address {addr} != filename address {expected_addr}")
        return key_bytes, addr


def _ensure_ob_key(path: Path, avoid_addrs: set[str] | None = None) -> str:
    if path.is_file():
        return _address_from_key_bytes(path.read_bytes())
    avoid = avoid_addrs or set()
    for _ in range(5):
        key_bytes, addr = _generate_ob_master_key()
        if addr not in avoid:
            _atomic_write_bytes(path, key_bytes, mode=0o600)
            return addr
    raise RuntimeError(f"failed to generate distinct Onionbalance key for {path}")


def cmd_init(args: argparse.Namespace) -> int:
    fpr = _ensure_identity_key(uid=args.uid)
    master_addr = _ensure_ob_key(MASTER_KEY_PATH)
    backup_addr = _ensure_ob_key(BACKUP_KEY_PATH, avoid_addrs={master_addr})
    print(json.dumps({"master": master_addr, "backup": backup_addr, "identity_fpr": fpr}, sort_keys=True))
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    env = _gpg_env()
    fpr = _get_identity_fpr(env)
    if not fpr or not MASTER_KEY_PATH.is_file() or not BACKUP_KEY_PATH.is_file():
        print("vault is not initialized", file=sys.stderr)
        return 1
    master_addr = _address_from_key_bytes(MASTER_KEY_PATH.read_bytes())
    backup_addr = _address_from_key_bytes(BACKUP_KEY_PATH.read_bytes())
    # C10-L1: include archived compromised master addresses so renew-statement preserves supersedes chain.
    compromised = _load_compromised_addrs()
    print(
        json.dumps(
            {
                "master": master_addr,
                "backup": backup_addr,
                "identity_fpr": fpr,
                "compromised": compromised,
            },
            sort_keys=True,
        )
    )
    return 0


def cmd_export_identity_pub(args: argparse.Namespace) -> int:
    env = _gpg_env()
    fpr = _get_identity_fpr(env)
    if not fpr:
        print("vault identity key not initialized", file=sys.stderr)
        return 1
    cmd = ["gpg", "--batch", "--export"]
    if args.armored:
        cmd.insert(2, "--armor")
    cmd.append(fpr)
    res = subprocess.run(cmd, env=env, capture_output=True)
    if res.returncode != 0 or not res.stdout:
        detail = res.stderr.decode("utf-8", errors="replace").strip()
        print(f"gpg export identity failed: {detail}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(res.stdout)
    sys.stdout.buffer.flush()
    return 0


def _extract_pubkey_fpr(pubkey_bytes: bytes, env: dict[str, str]) -> str:
    res = subprocess.run(
        [
            "gpg",
            "--batch",
            "--with-colons",
            "--import-options",
            "show-only",
            "--import",
        ],
        input=pubkey_bytes,
        env=env,
        capture_output=True,
    )
    if res.returncode != 0:
        detail = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"failed to inspect pubkey: {detail}")
    saw_pub = False
    for line in res.stdout.decode("utf-8", errors="replace").splitlines():
        fields = line.split(":")
        if not fields:
            continue
        if fields[0] == "pub":
            saw_pub = True
        elif saw_pub and fields[0] == "fpr" and len(fields) > 9 and fields[9]:
            return fields[9]
    raise RuntimeError("could not find public key fingerprint in input")


def cmd_certify_content(args: argparse.Namespace) -> int:
    env = _gpg_env()
    identity_fpr = _get_identity_fpr(env)
    if not identity_fpr:
        print("vault identity key not initialized", file=sys.stderr)
        return 1

    if args.pubkey_file == "-":
        pubkey_bytes = sys.stdin.buffer.read()
    else:
        pubkey_bytes = Path(args.pubkey_file).read_bytes()

    if not pubkey_bytes:
        print("empty public key input", file=sys.stderr)
        return 1

    content_fpr = _extract_pubkey_fpr(pubkey_bytes, env)

    imp = subprocess.run(
        ["gpg", "--batch", "--import"],
        input=pubkey_bytes,
        env=env,
        capture_output=True,
    )
    if imp.returncode != 0:
        detail = imp.stderr.decode("utf-8", errors="replace").strip()
        print(f"gpg --import failed: {detail}", file=sys.stderr)
        return 1

    sig_time = _quantized_sig_time(env, identity_fpr, content_fpr)
    sign = subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--faked-system-time",
            sig_time,
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--local-user",
            identity_fpr,
            "--quick-sign-key",
            content_fpr,
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    if sign.returncode != 0:
        detail = (sign.stderr or sign.stdout).strip()
        print(f"gpg --quick-sign-key failed: {detail}", file=sys.stderr)
        return 1

    exp = subprocess.run(
        ["gpg", "--batch", "--armor", "--export", content_fpr],
        env=env,
        capture_output=True,
    )
    if exp.returncode != 0 or not exp.stdout:
        detail = exp.stderr.decode("utf-8", errors="replace").strip()
        print(f"gpg export certified key failed: {detail}", file=sys.stderr)
        return 1

    sys.stdout.buffer.write(exp.stdout)
    sys.stdout.buffer.flush()
    return 0


def _load_compromised_addrs() -> list[str]:
    if not COMPROMISED_KEYS_PATH.is_file():
        return []
    try:
        raw = json.loads(COMPROMISED_KEYS_PATH.read_text(encoding="utf-8"))
        return [str(x).strip().lower() for x in raw if isinstance(x, str) and x.strip()] if isinstance(raw, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _record_compromised_addr(addr: str) -> None:
    addrs = _load_compromised_addrs()
    clean = addr.strip().lower()
    if clean not in addrs:
        addrs.append(clean)
    _atomic_write_bytes(
        COMPROMISED_KEYS_PATH,
        (json.dumps(addrs, indent=2) + "\n").encode("utf-8"),
        mode=0o600,
    )


def _next_statement_serial(explicit: int | None = None) -> int:
    current = 0
    if STATEMENT_SERIAL_PATH.is_file():
        try:
            current = int(STATEMENT_SERIAL_PATH.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            current = 0
    nxt = explicit if explicit is not None else (current + 1)
    if nxt <= 0:
        raise ValueError(f"statement serial must be positive, got {nxt}")
    _atomic_write_bytes(STATEMENT_SERIAL_PATH, f"{nxt}\n".encode("ascii"), mode=0o644)
    return nxt


def cmd_sign_statement(args: argparse.Namespace) -> int:
    env = _gpg_env()
    identity_fpr = _get_identity_fpr(env)
    if not identity_fpr:
        print("vault identity key not initialized", file=sys.stderr)
        return 1

    # N4: derive authoritative addresses from the vault's own keys/state and refuse
    # any caller-supplied addresses that do not match the vault's actual keys.
    if not MASTER_KEY_PATH.is_file() or not BACKUP_KEY_PATH.is_file():
        print("vault master.key or backup.key missing", file=sys.stderr)
        return 1
    vault_master = _address_from_key_bytes(MASTER_KEY_PATH.read_bytes()).strip().lower()
    vault_backup = _address_from_key_bytes(BACKUP_KEY_PATH.read_bytes()).strip().lower()
    compromised_list = _load_compromised_addrs()
    vault_supersedes = compromised_list[-1].strip().lower() if compromised_list else None

    if getattr(args, "derive", False):
        cur_addr = vault_master
        bak_addr = vault_backup
        supersedes = vault_supersedes
    else:
        cur_addr = (args.current or "").strip().lower()
        bak_addr = (args.backup or "").strip().lower()
        raw_sup = (args.supersedes or "none").strip().lower()
        supersedes = None if raw_sup == "none" else raw_sup
        if cur_addr != vault_master:
            print(
                f"REFUSED: requested current ({cur_addr}) does not match vault master ({vault_master})",
                file=sys.stderr,
            )
            return 2
        if bak_addr != vault_backup:
            print(
                f"REFUSED: requested backup ({bak_addr}) does not match vault backup ({vault_backup})",
                file=sys.stderr,
            )
            return 2
        if supersedes is not None and supersedes not in set(compromised_list):
            print(
                f"REFUSED: requested supersedes ({supersedes}) is not a known archived vault master key",
                file=sys.stderr,
            )
            return 2

    # C8-M3: quantize statement issued/valid_until and OpenPGP signature time to UTC midnight.
    day_dt = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    issued = day_dt.strftime("%Y-%m-%dT00:00:00Z")
    valid_days = getattr(args, "valid_days", DEFAULT_STATEMENT_VALID_DAYS)
    valid_until = (day_dt + timedelta(days=int(valid_days))).strftime("%Y-%m-%dT00:00:00Z")
    serial = _next_statement_serial(getattr(args, "serial", None))
    st = Statement(
        issued=issued,
        current=cur_addr,
        backup=bak_addr,
        supersedes=supersedes,
        serial=serial,
        valid_until=valid_until,
    )
    rendered = render_statement(st)
    sig_time = _quantized_sig_time(env, identity_fpr)

    res = subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--faked-system-time",
            sig_time,
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--local-user",
            identity_fpr,
            "--clearsign",
        ],
        input=rendered.encode("utf-8"),
        env=env,
        capture_output=True,
    )
    if res.returncode != 0:
        detail = res.stderr.decode("utf-8", errors="replace").strip()
        print(f"gpg --clearsign failed: {detail}", file=sys.stderr)
        return 1

    sys.stdout.buffer.write(res.stdout)
    sys.stdout.buffer.flush()
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    path = MASTER_KEY_PATH if args.which == "master" else BACKUP_KEY_PATH
    if not path.is_file():
        print(f"key not found: {path}", file=sys.stderr)
        return 1
    key_bytes = path.read_bytes()
    addr = _address_from_key_bytes(key_bytes).strip().lower()
    if addr in set(_load_compromised_addrs()):
        print(f"refusing to export compromised key: {addr}", file=sys.stderr)
        return 3
    sys.stdout.buffer.write(key_bytes)
    sys.stdout.buffer.flush()
    return 0


def cmd_promote_backup(_args: argparse.Namespace) -> int:
    """Atomically archive compromised master.key, promote backup.key -> master.key, and mint a fresh backup.key."""
    if not MASTER_KEY_PATH.is_file() or not BACKUP_KEY_PATH.is_file():
        print("vault missing master.key or backup.key", file=sys.stderr)
        return 1

    old_master_bytes = MASTER_KEY_PATH.read_bytes()
    old_master_addr = _address_from_key_bytes(old_master_bytes).strip().lower()
    new_master_bytes = BACKUP_KEY_PATH.read_bytes()
    new_master_addr = _address_from_key_bytes(new_master_bytes).strip().lower()

    if new_master_addr == old_master_addr:
        print("backup.key matches master.key; refusing promote-backup", file=sys.stderr)
        return 1

    avoid = set(_load_compromised_addrs()) | {old_master_addr, new_master_addr}
    fresh_backup_bytes: bytes | None = None
    fresh_backup_addr = ""
    for _ in range(5):
        cand_bytes, cand_addr = _generate_ob_master_key()
        if cand_addr not in avoid:
            fresh_backup_bytes = cand_bytes
            fresh_backup_addr = cand_addr
            break
    if fresh_backup_bytes is None:
        print("failed to generate distinct fresh backup key", file=sys.stderr)
        return 1

    # 1. Archive old compromised master key (non-exportable) and record in compromised_keys.json.
    COMPROMISED_ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(COMPROMISED_ARCHIVE_DIR, 0o700)
    archive_path = COMPROMISED_ARCHIVE_DIR / f"{old_master_addr}.key"
    _atomic_write_bytes(archive_path, old_master_bytes, mode=0o400)
    _record_compromised_addr(old_master_addr)

    # 2. Atomically promote backup.key -> master.key BEFORE writing the new backup.key
    #    so the live key is never lost if interrupted.
    _atomic_write_bytes(MASTER_KEY_PATH, new_master_bytes, mode=0o600)
    _atomic_write_bytes(BACKUP_KEY_PATH, fresh_backup_bytes, mode=0o600)

    print(
        json.dumps(
            {
                "old_master": old_master_addr,
                "new_master": new_master_addr,
                "new_backup": fresh_backup_addr,
            },
            sort_keys=True,
        )
    )
    return 0


def cmd_rotate_backup(_args: argparse.Namespace) -> int:
    avoid: set[str] = set(_load_compromised_addrs())
    if MASTER_KEY_PATH.is_file():
        avoid.add(_address_from_key_bytes(MASTER_KEY_PATH.read_bytes()))
    if BACKUP_KEY_PATH.is_file():
        avoid.add(_address_from_key_bytes(BACKUP_KEY_PATH.read_bytes()))
    for _ in range(5):
        key_bytes, addr = _generate_ob_master_key()
        if addr not in avoid:
            _atomic_write_bytes(BACKUP_KEY_PATH, key_bytes, mode=0o600)
            print(addr)
            return 0
    print("failed to generate distinct backup key", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Operator offline vault CLI.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Initialize identity GPG key and master/backup Onionbalance keys.")
    p_init.add_argument("--uid", default=DEFAULT_UID)
    p_init.set_defaults(func=cmd_init)

    p_status = sub.add_parser("status", help="Print current master/backup addresses and identity fingerprint.")
    p_status.set_defaults(func=cmd_status)

    p_exp_id = sub.add_parser("export-identity-pub", help="Export the identity public key to stdout.")
    p_exp_id.add_argument("--armored", action="store_true", help="ASCII-armored output (.asc)")
    p_exp_id.set_defaults(func=cmd_export_identity_pub)

    p_cert = sub.add_parser("certify-content", help="Certify a content-signing public key with the identity key.")
    p_cert.add_argument("pubkey_file", nargs="?", default="-", help="Path to content pubkey, or '-' for stdin")
    p_cert.set_defaults(func=cmd_certify_content)

    p_stmt = sub.add_parser("sign-statement", help="Clear-sign a blog-address-statement v1 document.")
    p_stmt.add_argument("current", nargs="?", default=None)
    p_stmt.add_argument("backup", nargs="?", default=None)
    p_stmt.add_argument("supersedes", nargs="?", default=None)
    p_stmt.add_argument("--derive", action="store_true", help="Derive current/backup/supersedes directly from vault keys (N4).")
    p_stmt.add_argument("--serial", type=int, default=None)
    p_stmt.add_argument("--valid-days", type=int, default=DEFAULT_STATEMENT_VALID_DAYS)
    p_stmt.set_defaults(func=cmd_sign_statement)

    p_exp = sub.add_parser("export", help="Export raw master or backup Onionbalance key bytes to stdout.")
    p_exp.add_argument("which", choices=["master", "backup"])
    p_exp.set_defaults(func=cmd_export)

    p_prom = sub.add_parser(
        "promote-backup",
        help="Archive compromised master.key, promote backup.key -> master.key, and mint a fresh backup.key.",
    )
    p_prom.set_defaults(func=cmd_promote_backup)

    p_rot = sub.add_parser("rotate-backup", help="Generate a fresh backup key replacing backup.key.")
    p_rot.set_defaults(func=cmd_rotate_backup)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
