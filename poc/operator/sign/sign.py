#!/usr/bin/env python3
"""Operator content-signing helper (`op-sign`)."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath

from pocblog.bundle import make_bundle

DEFAULT_GNUPGHOME = Path("/home/op/.gnupg")
DEFAULT_UID = "PoC Content <content@invalid>"


def _resolve_gnupghome(gnupghome: Path | None = None) -> Path:
    if gnupghome is not None:
        return Path(gnupghome)
    return Path(os.environ.get("GNUPGHOME", str(DEFAULT_GNUPGHOME)))


def _gpg_env(gnupghome: Path | None = None) -> dict[str, str]:
    home = _resolve_gnupghome(gnupghome)
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    env = os.environ.copy()
    env["GNUPGHOME"] = str(home)
    return env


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


def _utc_midnight_ts() -> int:
    return (int(time.time()) // 86400) * 86400


def _primary_secret_creation_ts(env: dict[str, str]) -> int:
    res = subprocess.run(
        ["gpg", "--batch", "--with-colons", "--list-secret-keys"],
        env=env,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return 0
    for line in res.stdout.splitlines():
        fields = line.split(":")
        if fields and fields[0] == "sec" and len(fields) > 5 and fields[5].isdigit():
            return int(fields[5])
    return 0


def _quantized_sig_time(sde: int | None, env: dict[str, str]) -> str:
    """Return a GPG --faked-system-time value quantized to UTC slot/midnight (C8-M3)."""
    target = int(sde) if sde is not None else _utc_midnight_ts()
    created = _primary_secret_creation_ts(env)
    eff = max(target, created) if created else target
    return f"{eff}!"


def ensure_key(uid: str = DEFAULT_UID, gnupghome: Path | None = None) -> str:
    """Ensure an ed25519 content-signing key exists in GNUPGHOME and return its fingerprint."""
    env = _gpg_env(gnupghome)
    existing = _primary_secret_fpr(env)
    if existing:
        return existing

    # C8-M3: quantize key creation timestamp to UTC midnight so keygen never leaks operator timezone/hours.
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
        raise RuntimeError(f"gpg key generation failed: {detail}")

    fpr = _primary_secret_fpr(env)
    if not fpr:
        raise RuntimeError("gpg key generated, but fingerprint could not be read")
    return fpr


def sign_posts(public: Path, gnupghome: Path | None = None, sde: int | None = None) -> int:
    """Write detached ASCII-armored `source.md.asc` next to every `source.md` under *public*."""
    public = Path(public)
    env = _gpg_env(gnupghome)
    sig_time = _quantized_sig_time(sde, env)
    count = 0

    for src_md in sorted(public.rglob("source.md")):
        if not src_md.is_file() or src_md.is_symlink():
            continue
        asc_path = src_md.with_name("source.md.asc")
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
                "--armor",
                "--detach-sign",
                "--output",
                str(asc_path),
                str(src_md),
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            raise RuntimeError(f"gpg sign failed for {src_md}: {detail}")
        count += 1

    return count


def sign_manifest(public: Path, gnupghome: Path | None = None, sde: int | None = None) -> Path:
    """M10 / C8-M3: write clear-signed `MANIFEST.txt.asc` with slot-quantized signature timestamp."""
    public = Path(public)
    env = _gpg_env(gnupghome)
    sig_time = _quantized_sig_time(sde, env)
    manifest_asc = public / "MANIFEST.txt.asc"
    lines: list[str] = []
    for p in sorted(public.rglob("*"), key=lambda x: x.relative_to(public).as_posix()):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(public).as_posix()
        if rel in {"MANIFEST.txt.asc", "MANIFEST.json"}:
            continue
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{digest}  {rel}")
    body = ("\n".join(lines) + "\n").encode("utf-8")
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
            "--clearsign",
            "--output",
            str(manifest_asc),
        ],
        input=body,
        env=env,
        capture_output=True,
    )
    if res.returncode != 0:
        detail = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"gpg clearsign MANIFEST.txt.asc failed: {detail}")
    return manifest_asc


def bundle_and_sign(
    public: Path,
    version: int,
    out: Path,
    sde: int,
    gnupghome: Path | None = None,
) -> tuple[Path, Path]:
    """Build deterministic `bundle-<version>.tar` and detached `bundle-<version>.tar.sig`."""
    env = _gpg_env(gnupghome)
    sig_time = _quantized_sig_time(sde, env)
    sign_manifest(Path(public), gnupghome=gnupghome, sde=sde)
    tar_path = make_bundle(Path(public), version, Path(out), sde)
    sig_path = tar_path.with_name(tar_path.name + ".sig")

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
            "--detach-sign",
            "--output",
            str(sig_path),
            str(tar_path),
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise RuntimeError(f"gpg bundle sign failed for {tar_path}: {detail}")

    return tar_path, sig_path


def _export_public_bytes(armored: bool, gnupghome: Path | None = None) -> bytes:
    env = _gpg_env(gnupghome)
    cmd = ["gpg", "--batch", "--export"]
    if armored:
        cmd.insert(2, "--armor")
    res = subprocess.run(cmd, env=env, capture_output=True)
    if res.returncode != 0:
        detail = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"gpg --export failed: {detail}")
    if not res.stdout:
        raise RuntimeError("no public key available to export")
    return res.stdout


def export_public_key(
    out: Path,
    armored: bool | None = None,
    gnupghome: Path | None = None,
) -> Path:
    """Export the content-signing public key to *out* (armored if `.asc`, binary otherwise)."""
    out = Path(out)
    use_armor = (out.suffix.lower() == ".asc") if armored is None else bool(armored)
    data = _export_public_bytes(armored=use_armor, gnupghome=gnupghome)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    return out


def import_cert(cert_data: bytes, gnupghome: Path | None = None) -> None:
    """Import a certified public key (e.g. signed by op-vault identity key) into GNUPGHOME."""
    env = _gpg_env(gnupghome)
    res = subprocess.run(
        ["gpg", "--batch", "--import"],
        input=cert_data,
        env=env,
        capture_output=True,
    )
    if res.returncode != 0:
        detail = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"gpg --import failed: {detail}")


def _safe_extract_tar_stream(stream: io.BufferedIOBase, dest: Path) -> None:
    dest_root = dest.resolve()

    def _filter(member: tarfile.TarInfo, dest_path: str) -> tarfile.TarInfo:
        if member.issym() or member.islnk() or member.isdev() or member.isfifo():
            raise RuntimeError(f"unsafe tar member type: {member.name!r}")
        if not (member.isreg() or member.isdir()):
            raise RuntimeError(f"unsupported tar member type: {member.name!r}")
        raw = member.name.rstrip("/") if member.isdir() else member.name
        if not raw or raw.startswith("/") or "\\" in raw or "\x00" in raw:
            raise RuntimeError(f"invalid tar member path: {member.name!r}")
        parts = PurePosixPath(raw).parts
        if not parts or any(p in {"", ".", ".."} for p in parts):
            raise RuntimeError(f"path traversal in tar member: {member.name!r}")
        target = (dest_root / raw).resolve()
        target.relative_to(dest_root)
        return member.replace(
            name=raw,
            mode=0o755 if member.isdir() else 0o644,
            uid=0,
            gid=0,
            uname="",
            gname="",
            deep=False,
        )

    with tarfile.open(fileobj=stream, mode="r|") as tf:
        tf.extractall(path=dest, filter=_filter)


def _write_files_tar_stdout(files: list[Path], sde: int) -> None:
    with tarfile.open(
        fileobj=sys.stdout.buffer, mode="w|", format=tarfile.GNU_FORMAT
    ) as tf:
        for file_path in files:
            data = file_path.read_bytes()
            info = tarfile.TarInfo(name=file_path.name)
            info.type = tarfile.REGTYPE
            info.mode = 0o644
            info.size = len(data)
            info.mtime = sde
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(data))
    sys.stdout.buffer.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Operator content-signing CLI.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create content-signing key if missing and print fingerprint.")
    p_init.add_argument("--uid", default=DEFAULT_UID)

    p_exp = sub.add_parser("export-public", help="Export the content-signing public key.")
    p_exp.add_argument("--out", type=str, default="-", help="Output path, or '-' for stdout")
    grp_fmt = p_exp.add_mutually_exclusive_group()
    grp_fmt.add_argument("--armor", action="store_true", help="ASCII-armored output (.asc)")
    grp_fmt.add_argument("--binary", action="store_true", help="Binary keyring output (.gpg)")

    p_imp = sub.add_parser("import-cert", help="Import a certified public key from file or stdin.")
    p_imp.add_argument("path", nargs="?", default="-", help="Path to cert file, or '-' for stdin")

    p_posts = sub.add_parser("sign-posts", help="Detached-sign every source.md under --public.")
    p_posts.add_argument("--public", type=Path, required=True)
    p_posts.add_argument("--sde", type=int, default=None)

    p_bas = sub.add_parser("bundle-and-sign", help="Create and sign bundle-<version>.tar.")
    p_bas.add_argument("--public", type=Path, required=True)
    p_bas.add_argument("--version", type=int, required=True)
    p_bas.add_argument("--out", type=Path, required=True)
    p_bas.add_argument("--sde", type=int, required=True)

    p_sb = sub.add_parser(
        "sign-bundle",
        help="Sign posts in a public dir (or stdin tar), create bundle + sig, and optionally tar to stdout.",
    )
    grp_in = p_sb.add_mutually_exclusive_group(required=True)
    grp_in.add_argument("--public", type=Path, help="Input public site directory")
    grp_in.add_argument("--stdin-tar", action="store_true", help="Read public site tar from stdin")
    p_sb.add_argument("--version", type=int, required=True)
    p_sb.add_argument("--sde", type=int, required=True)
    grp_out = p_sb.add_mutually_exclusive_group(required=True)
    grp_out.add_argument("--out", type=Path, help="Output directory for bundle and signature")
    grp_out.add_argument(
        "--out-tar-stdout",
        action="store_true",
        help="Write a tar containing bundle-<N>.tar and bundle-<N>.tar.sig to stdout",
    )

    args = parser.parse_args(argv)

    if args.cmd == "init":
        print(ensure_key(uid=args.uid))
        return 0

    if args.cmd == "export-public":
        if args.out == "-":
            use_armor = bool(args.armor)
            sys.stdout.buffer.write(_export_public_bytes(armored=use_armor))
            sys.stdout.buffer.flush()
        else:
            armored: bool | None = True if args.armor else (False if args.binary else None)
            export_public_key(Path(args.out), armored=armored)
        return 0

    if args.cmd == "import-cert":
        if args.path == "-":
            data = sys.stdin.buffer.read()
        else:
            data = Path(args.path).read_bytes()
        import_cert(data)
        return 0

    if args.cmd == "sign-posts":
        count = sign_posts(args.public, sde=args.sde)
        print(count)
        return 0

    if args.cmd == "bundle-and-sign":
        tar_path, sig_path = bundle_and_sign(args.public, args.version, args.out, args.sde)
        print(json.dumps({"tar": str(tar_path), "sig": str(sig_path)}))
        return 0

    if args.cmd == "sign-bundle":
        with tempfile.TemporaryDirectory(prefix="opsign-") as tmp_str:
            tmp_dir = Path(tmp_str)
            if args.stdin_tar:
                public_dir = tmp_dir / "public"
                public_dir.mkdir()
                _safe_extract_tar_stream(sys.stdin.buffer, public_dir)
            else:
                public_dir = args.public

            signed_count = sign_posts(public_dir, sde=args.sde)
            out_dir = tmp_dir / "out" if args.out_tar_stdout else args.out
            tar_path, sig_path = bundle_and_sign(public_dir, args.version, out_dir, args.sde)

            if args.out_tar_stdout:
                _write_files_tar_stdout([tar_path, sig_path], args.sde)
            else:
                print(
                    json.dumps(
                        {
                            "signed_posts": signed_count,
                            "tar": str(tar_path),
                            "sig": str(sig_path),
                        }
                    )
                )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
