"""Signed content bundles, inbox verification/staging, and slot-based activation."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from pocblog.leakcheck import Finding, find_secrets

_BUNDLE_FILENAME_RE = re.compile(r"^bundle-(\d+)\.tar$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_NAME = "MANIFEST.json"
_TAR_BLOCK_SIZE = 512
_TAR_EOF_SIZE = 1024
_MAX_TAR_BYTES = 256 * 1024 * 1024  # 256 MiB upload cap (H6/L7)
_MAX_SIG_BYTES = 64 * 1024          # 64 KiB signature cap
_MAX_VERSION_JUMP = 100             # Prevent typo lockout (L5)
_GPGV_TIMEOUT_S = 30                # Prevent hung gpgv (H6/L4)


class LeakError(Exception):
    """Raised when secret material is found in a directory being bundled."""

    def __init__(self, findings: list[Finding]) -> None:
        self.findings: list[Finding] = list(findings)
        summary = ", ".join(f"{f.kind}:{f.path}" for f in self.findings[:5])
        if len(self.findings) > 5:
            summary += f", ... (+{len(self.findings) - 5} more)"
        super().__init__(f"refusing to bundle: {len(self.findings)} finding(s): {summary}")


class BundleError(Exception):
    """Raised when bundle creation, verification, or integrity checking fails."""

    def __init__(self, reason: str) -> None:
        self.reason: str = reason
        super().__init__(reason)


@dataclass(frozen=True)
class Manifest:
    version: int
    files: dict[str, str]


def _validate_rel_posix_path(raw: str, *, allow_trailing_slash: bool = False) -> str:
    """Validate that a tar member or manifest path is a safe relative POSIX path."""
    if not raw or "\x00" in raw or "\\" in raw:
        raise BundleError(f"invalid member path: {raw!r}")
    if raw.startswith("/"):
        raise BundleError(f"absolute path not allowed: {raw!r}")

    normalized = raw.rstrip("/") if allow_trailing_slash else raw
    if not normalized:
        raise BundleError(f"invalid member path: {raw!r}")
    if "//" in normalized:
        raise BundleError(f"empty path segment not allowed: {raw!r}")

    parts = PurePosixPath(normalized).parts
    if not parts or any(p in {"", ".", ".."} for p in parts):
        raise BundleError(f"path traversal not allowed: {raw!r}")

    return normalized


def _new_tarinfo(name: str, *, is_dir: bool, size: int, mtime: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
    info.mode = 0o755 if is_dir else 0o644
    info.size = 0 if is_dir else size
    info.mtime = mtime
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    return info


def make_bundle(
    public_dir: Path,
    version: int,
    out_dir: Path,
    source_date_epoch: int,
) -> Path:
    """Create a deterministic, leak-checked tar bundle `bundle-<version>.tar`."""
    if isinstance(version, bool) or not isinstance(version, int) or version <= 0:
        raise ValueError(f"version must be a positive integer, got {version!r}")

    public_dir = Path(public_dir)
    out_dir = Path(out_dir)

    findings = find_secrets(public_dir)
    if findings:
        raise LeakError(findings)

    dirs: list[str] = []
    files_data: dict[str, bytes] = {}
    file_hashes: dict[str, str] = {}

    for entry in sorted(
        public_dir.rglob("*"),
        key=lambda p: p.relative_to(public_dir).as_posix(),
    ):
        rel = entry.relative_to(public_dir).as_posix()
        _validate_rel_posix_path(rel)

        if entry.is_symlink():
            raise BundleError(f"symlink not allowed in public_dir: {rel}")
        if entry.is_dir():
            dirs.append(rel)
        elif entry.is_file():
            if rel == _MANIFEST_NAME:
                raise BundleError(f"public_dir must not contain {_MANIFEST_NAME}")
            data = entry.read_bytes()
            files_data[rel] = data
            file_hashes[rel] = hashlib.sha256(data).hexdigest()
        else:
            raise BundleError(f"unsupported file type in public_dir: {rel}")

    manifest_obj = {
        "version": version,
        "files": {k: file_hashes[k] for k in sorted(file_hashes)},
    }
    manifest_bytes = (
        json.dumps(manifest_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode("utf-8")

    # Combine all members in sorted order for byte-for-byte determinism.
    entries: list[tuple[str, bool, bytes | None]] = []
    entries.append((_MANIFEST_NAME, False, manifest_bytes))
    for rel in dirs:
        entries.append((rel, True, None))
    for rel, data in files_data.items():
        entries.append((rel, False, data))
    entries.sort(key=lambda item: item[0])

    sde = int(source_date_epoch)
    out_dir.mkdir(parents=True, exist_ok=True)
    tar_path = out_dir / f"bundle-{version}.tar"

    fd, tmp_name = tempfile.mkstemp(prefix=f".bundle-{version}-", suffix=".tmp", dir=out_dir)
    tmp_path = Path(tmp_name)
    try:
        os.close(fd)
        with tarfile.open(tmp_path, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for name, is_dir, data in entries:
                if is_dir:
                    tf.addfile(_new_tarinfo(name, is_dir=True, size=0, mtime=sde))
                else:
                    assert data is not None
                    tf.addfile(
                        _new_tarinfo(name, is_dir=False, size=len(data), mtime=sde),
                        io.BytesIO(data),
                    )
        os.replace(tmp_path, tar_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    return tar_path


def _check_tar_eof(tar_path: Path, max_end: int, tar_size: int) -> None:
    """Verify the archive ends with at least two 512-byte NUL EOF blocks."""
    if tar_size < max_end + _TAR_EOF_SIZE:
        raise BundleError("corrupt or truncated tar: missing EOF blocks")
    with tar_path.open("rb") as fh:
        fh.seek(max_end)
        eof_bytes = fh.read(_TAR_EOF_SIZE)
    if len(eof_bytes) != _TAR_EOF_SIZE or eof_bytes != b"\x00" * _TAR_EOF_SIZE:
        raise BundleError("corrupt or truncated tar: invalid EOF blocks")


def verify_bundle(tar_path: Path, sig_path: Path, keyring: Path) -> Manifest:
    """Verify a bundle's OpenPGP signature, tar safety, truncation, and MANIFEST hashes."""
    tar_path = Path(tar_path)
    sig_path = Path(sig_path)
    keyring = Path(keyring)

    if not tar_path.is_file():
        raise BundleError(f"bundle tar not found: {tar_path}")
    if not sig_path.is_file():
        raise BundleError(f"missing signature: {sig_path}")
    if not keyring.is_file():
        raise BundleError(f"keyring not found: {keyring}")

    try:
        res = subprocess.run(
            ["gpgv", "--keyring", str(keyring.resolve()), str(sig_path), str(tar_path)],
            capture_output=True,
            text=True,
            timeout=_GPGV_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        raise BundleError(f"signature verification timed out after {_GPGV_TIMEOUT_S}s") from exc
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise BundleError(f"signature verification failed: {detail}")

    tar_size = tar_path.stat().st_size
    if tar_size == 0 or tar_size % _TAR_BLOCK_SIZE != 0:
        raise BundleError("corrupt or truncated tar: invalid archive size")

    seen_names: set[str] = set()
    file_hashes: dict[str, str] = {}
    manifest_raw: bytes | None = None
    max_end = 0

    try:
        with tarfile.open(tar_path, mode="r:") as tf:
            members = tf.getmembers()
            for member in members:
                if member.issym() or member.islnk():
                    raise BundleError(f"symlink or hardlink not allowed: {member.name!r}")
                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    raise BundleError(f"device or fifo not allowed: {member.name!r}")
                if not (member.isreg() or member.isdir()):
                    raise BundleError(f"unsupported tar member type: {member.name!r}")

                rel = _validate_rel_posix_path(
                    member.name, allow_trailing_slash=member.isdir()
                )
                if rel in seen_names:
                    raise BundleError(f"duplicate tar member: {rel!r}")
                seen_names.add(rel)

                if member.size < 0:
                    raise BundleError(f"negative member size: {rel!r}")

                padded_size = (
                    (member.size + _TAR_BLOCK_SIZE - 1) // _TAR_BLOCK_SIZE
                ) * _TAR_BLOCK_SIZE
                member_end = member.offset_data + padded_size
                if member.offset_data + member.size > tar_size or member_end > tar_size:
                    raise BundleError(f"truncated tar member: {rel!r}")
                if member_end > max_end:
                    max_end = member_end

                if member.isreg():
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        raise BundleError(f"cannot read tar member: {rel!r}")
                    data = extracted.read()
                    if len(data) != member.size:
                        raise BundleError(f"truncated tar member: {rel!r}")
                    if rel == _MANIFEST_NAME:
                        manifest_raw = data
                    else:
                        file_hashes[rel] = hashlib.sha256(data).hexdigest()
    except BundleError:
        raise
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise BundleError(f"corrupt or truncated tar: {exc}") from exc

    _check_tar_eof(tar_path, max_end, tar_size)

    if manifest_raw is None:
        raise BundleError(f"missing {_MANIFEST_NAME} in bundle")

    try:
        manifest_obj = json.loads(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleError(f"invalid {_MANIFEST_NAME}: {exc}") from exc

    if not isinstance(manifest_obj, dict):
        raise BundleError(f"invalid {_MANIFEST_NAME}: expected JSON object")

    version = manifest_obj.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version <= 0:
        raise BundleError(f"invalid {_MANIFEST_NAME}: version must be a positive int")

    manifest_files = manifest_obj.get("files")
    if not isinstance(manifest_files, dict):
        raise BundleError(f"invalid {_MANIFEST_NAME}: files must be an object")

    checked_files: dict[str, str] = {}
    for rel, expected_hash in manifest_files.items():
        if not isinstance(rel, str) or not isinstance(expected_hash, str):
            raise BundleError(f"invalid {_MANIFEST_NAME}: non-string file entry")
        clean_rel = _validate_rel_posix_path(rel)
        if clean_rel == _MANIFEST_NAME:
            raise BundleError(f"invalid {_MANIFEST_NAME}: manifest must not list itself")
        if not _SHA256_HEX_RE.fullmatch(expected_hash):
            raise BundleError(f"invalid sha256 digest for {clean_rel!r}")
        checked_files[clean_rel] = expected_hash

    missing = sorted(set(checked_files) - set(file_hashes))
    if missing:
        raise BundleError(f"manifest file(s) missing from tar: {', '.join(missing)}")

    extra = sorted(set(file_hashes) - set(checked_files))
    if extra:
        raise BundleError(f"unexpected file(s) not in manifest: {', '.join(extra)}")

    for rel, expected_hash in checked_files.items():
        actual_hash = file_hashes[rel]
        if actual_hash != expected_hash:
            raise BundleError(
                f"sha256 mismatch for {rel!r}: expected {expected_hash}, got {actual_hash}"
            )

    return Manifest(version=version, files=checked_files)


def _safe_tar_filter(member: tarfile.TarInfo, dest_path: str) -> tarfile.TarInfo:
    """Strict tarfile extraction filter rejecting any unsafe member."""
    if member.issym() or member.islnk():
        raise BundleError(f"symlink or hardlink not allowed: {member.name!r}")
    if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
        raise BundleError(f"device or fifo not allowed: {member.name!r}")
    if not (member.isreg() or member.isdir()):
        raise BundleError(f"unsupported tar member type: {member.name!r}")

    rel = _validate_rel_posix_path(member.name, allow_trailing_slash=member.isdir())
    dest_root = Path(dest_path).resolve()
    target = (dest_root / rel).resolve()
    try:
        target.relative_to(dest_root)
    except ValueError as exc:
        raise BundleError(f"extraction path escapes destination: {member.name!r}") from exc

    return member.replace(
        name=rel,
        mode=0o755 if member.isdir() else 0o644,
        uid=0,
        gid=0,
        uname="",
        gname="",
        deep=False,
    )


def _extract_verified_bundle(tar_path: Path, releases_dir: Path, version: int) -> Path:
    releases_dir.mkdir(parents=True, exist_ok=True)
    final_dir = releases_dir / str(version)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f".staging-{version}-", dir=releases_dir))
    try:
        os.chmod(tmp_dir, 0o755)
        with tarfile.open(tar_path, mode="r:") as tf:
            tf.extractall(path=tmp_dir, filter=_safe_tar_filter)
        os.rename(tmp_dir, final_dir)
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise
    return final_dir


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _safe_copy_nofollow(src: Path, dst: Path, *, max_bytes: int) -> None:
    """Open *src* once with O_NOFOLLOW, verify regular file & size cap, and copy to *dst* (H5/H6)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(src), flags)
    except OSError as exc:
        raise BundleError(f"refusing unsafe or symlinked upload {src.name!r}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BundleError(f"upload is not a regular file: {src.name!r}")
        if st.st_size > max_bytes:
            raise BundleError(f"upload exceeds size limit ({st.st_size} > {max_bytes}): {src.name!r}")
        total = 0
        with os.fdopen(fd, "rb") as src_fh:
            fd = -1
            with dst.open("wb") as dst_fh:
                while True:
                    chunk = src_fh.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise BundleError(f"upload grew past size limit: {src.name!r}")
                    dst_fh.write(chunk)
    finally:
        if fd >= 0:
            os.close(fd)


def _reject_upload(
    state_dir: Path,
    tar_path: Path,
    sig_path: Path | None,
    reason: str,
    *,
    staged_tar: Path | None = None,
    staged_sig: Path | None = None,
) -> None:
    """Record rejected bundle in root-owned `state_dir/rejected` (never inside inbox) (H6)."""
    rejected_dir = state_dir / "rejected"
    rejected_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(rejected_dir, 0o750)

    if staged_tar is not None and staged_tar.is_file():
        os.replace(staged_tar, rejected_dir / tar_path.name)
    elif not tar_path.is_symlink() and tar_path.is_file():
        try:
            _safe_copy_nofollow(tar_path, rejected_dir / tar_path.name, max_bytes=_MAX_TAR_BYTES)
        except BundleError:
            pass
    tar_path.unlink(missing_ok=True)

    if sig_path is not None:
        if staged_sig is not None and staged_sig.is_file():
            os.replace(staged_sig, rejected_dir / sig_path.name)
        elif not sig_path.is_symlink() and sig_path.is_file():
            try:
                _safe_copy_nofollow(sig_path, rejected_dir / sig_path.name, max_bytes=_MAX_SIG_BYTES)
            except BundleError:
                pass
        sig_path.unlink(missing_ok=True)

    reason_path = rejected_dir / f"{tar_path.name}.reason"
    _atomic_write_text(reason_path, f"{reason.strip()}\n")


def current_version(state_dir: Path) -> int:
    """Return the currently active bundle version, or 0 if none is active."""
    version_file = Path(state_dir) / "version"
    if not version_file.is_file():
        return 0
    raw = version_file.read_text(encoding="utf-8").strip()
    if not raw:
        return 0
    return int(raw)


def process_inbox(
    inbox: Path,
    state_dir: Path,
    keyring: Path,
    now: float,
    *,
    max_version_jump: int = _MAX_VERSION_JUMP,
    slot_seconds: int = 300,
) -> list[int]:
    """Verify, anti-rollback check, and stage bundles from *inbox* into *state_dir* (TOCTOU & symlink safe)."""
    if slot_seconds <= 0:
        raise ValueError(f"slot_seconds must be positive, got {slot_seconds!r}")
    inbox = Path(inbox)
    state_dir = Path(state_dir)
    keyring = Path(keyring)

    if not inbox.is_dir() or inbox.is_symlink():
        return []

    releases_dir = state_dir / "releases"
    staged_dir = state_dir / "staged"
    verify_root = state_dir / ".verify-tmp"
    verify_root.mkdir(parents=True, exist_ok=True)
    os.chmod(verify_root, 0o700)
    staged_versions: list[int] = []

    for entry in sorted(inbox.iterdir(), key=lambda p: p.name):
        # H6: never follow symlinks inside user-writable inbox.
        try:
            st = os.lstat(entry)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            if _BUNDLE_FILENAME_RE.fullmatch(entry.name):
                _reject_upload(state_dir, entry, None, f"symlink upload rejected: {entry.name}")
            continue
        if stat.S_ISDIR(st.st_mode) or entry.name.endswith(".part"):
            continue

        match = _BUNDLE_FILENAME_RE.fullmatch(entry.name)
        if match is None:
            continue

        version = int(match.group(1))
        if version <= 0:
            _reject_upload(state_dir, entry, None, f"invalid bundle version: {version}")
            continue

        primary_sig = inbox / f"{entry.name}.sig"
        alt_sig = inbox / f"bundle-{version}.sig"
        sig_part = inbox / f"{entry.name}.sig.part"
        alt_sig_part = inbox / f"bundle-{version}.sig.part"

        sig_path: Path | None
        if primary_sig.exists() or primary_sig.is_symlink():
            sig_path = primary_sig
        elif alt_sig.exists() or alt_sig.is_symlink():
            sig_path = alt_sig
        else:
            if sig_part.exists() or alt_sig_part.exists():
                # Signature upload still in progress.
                continue
            _reject_upload(state_dir, entry, None, "unsigned bundle: missing signature file")
            continue

        # H5: copy tar & sig once with O_NOFOLLOW into root-owned private staging dir BEFORE gpgv & extraction.
        work_dir = Path(tempfile.mkdtemp(prefix=f"v{version}-", dir=verify_root))
        os.chmod(work_dir, 0o700)
        try:
            local_tar = work_dir / entry.name
            local_sig = work_dir / sig_path.name
            try:
                _safe_copy_nofollow(entry, local_tar, max_bytes=_MAX_TAR_BYTES)
                _safe_copy_nofollow(sig_path, local_sig, max_bytes=_MAX_SIG_BYTES)
            except BundleError as exc:
                _reject_upload(state_dir, entry, sig_path, exc.reason, staged_tar=local_tar, staged_sig=local_sig)
                continue

            try:
                manifest = verify_bundle(local_tar, local_sig, keyring)
            except BundleError as exc:
                _reject_upload(state_dir, entry, sig_path, exc.reason, staged_tar=local_tar, staged_sig=local_sig)
                continue

            if manifest.version != version:
                _reject_upload(
                    state_dir,
                    entry,
                    sig_path,
                    f"version mismatch: filename says {version}, manifest says {manifest.version}",
                    staged_tar=local_tar,
                    staged_sig=local_sig,
                )
                continue

            cur = current_version(state_dir)
            if version <= cur:
                _reject_upload(
                    state_dir,
                    entry,
                    sig_path,
                    f"rollback rejected: version {version} <= current version {cur}",
                    staged_tar=local_tar,
                    staged_sig=local_sig,
                )
                continue

            if cur > 0 and max_version_jump > 0 and version > cur + max_version_jump:
                _reject_upload(
                    state_dir,
                    entry,
                    sig_path,
                    f"version jump too large: {version} > {cur} + {max_version_jump}",
                    staged_tar=local_tar,
                    staged_sig=local_sig,
                )
                continue

            if (releases_dir / str(version)).exists() or (staged_dir / f"{version}.json").exists():
                _reject_upload(
                    state_dir,
                    entry,
                    sig_path,
                    f"rollback rejected: version {version} is already staged",
                    staged_tar=local_tar,
                    staged_sig=local_sig,
                )
                continue

            try:
                _extract_verified_bundle(local_tar, releases_dir, version)
            except BundleError as exc:
                _reject_upload(state_dir, entry, sig_path, exc.reason, staged_tar=local_tar, staged_sig=local_sig)
                continue

            # C9-L7 / C12-I5: quantize staged_at AND persistent filesystem mtime/atime to the slot
            # boundary so a seized front never leaks exact second-level operator upload timestamps.
            staged_slot = math.floor(now / slot_seconds)
            staged_at = float(staged_slot * slot_seconds)
            staged_meta_path = staged_dir / f"{version}.json"
            staged_payload = json.dumps(
                {"version": version, "staged_slot": staged_slot, "staged_at": staged_at},
                sort_keys=True,
            ) + "\n"
            _atomic_write_text(staged_meta_path, staged_payload)
            try:
                os.utime(staged_meta_path, (staged_at, staged_at))
                rel_path = releases_dir / str(version)
                if rel_path.is_dir():
                    for root_str, dirnames, filenames in os.walk(rel_path, topdown=False):
                        root_p = Path(root_str)
                        for fn in filenames:
                            os.utime(root_p / fn, (staged_at, staged_at), follow_symlinks=False)
                        for dn in dirnames:
                            os.utime(root_p / dn, (staged_at, staged_at), follow_symlinks=False)
                        os.utime(root_p, (staged_at, staged_at), follow_symlinks=False)
            except OSError:
                pass

            entry.unlink(missing_ok=True)
            sig_path.unlink(missing_ok=True)
            staged_versions.append(version)
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    return staged_versions


def activate_due(state_dir: Path, now: float, slot_seconds: int) -> int | None:
    """Activate the highest staged version whose slot boundary has passed."""
    if slot_seconds <= 0:
        raise ValueError(f"slot_seconds must be positive, got {slot_seconds!r}")

    state_dir = Path(state_dir)
    staged_dir = state_dir / "staged"
    releases_dir = state_dir / "releases"

    if not staged_dir.is_dir():
        return None

    cur = current_version(state_dir)
    due_versions: list[int] = []
    staged_files: dict[int, Path] = {}

    for meta_path in sorted(staged_dir.glob("*.json")):
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            version = int(meta["version"])
            staged_at = float(meta["staged_at"])
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            continue

        staged_files[version] = meta_path
        due_at = (math.floor(staged_at / slot_seconds) + 1) * slot_seconds
        if now >= due_at and version > cur and (releases_dir / str(version)).is_dir():
            due_versions.append(version)

    if not due_versions:
        return None

    best = max(due_versions)

    # Atomically swap state_dir/current -> releases/{best}.
    current_link = state_dir / "current"
    tmp_link = state_dir / f".current.tmp.{os.getpid()}.{best}"
    tmp_link.unlink(missing_ok=True)
    try:
        os.symlink(f"releases/{best}", tmp_link)
        os.replace(tmp_link, current_link)
    except BaseException:
        tmp_link.unlink(missing_ok=True)
        raise

    _atomic_write_text(state_dir / "version", f"{best}\n")

    # Clear staged markers for all versions <= best.
    for ver, meta_path in staged_files.items():
        if ver <= best:
            meta_path.unlink(missing_ok=True)

    return best
