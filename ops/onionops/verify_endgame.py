"""Automated EndGame signed-archive gate verifier (Production Gate #2).

Eliminates manually checking SHA-256, OpenPGP signature, excluded files, and diffing
every kept file between Dread's signed `/EndGameV3.tar.gz` and our audited commit
`c052a294b0d6bd3169c7cafdb43a89da1582de9d` (`poc/endgame/kept/`).
"""

from __future__ import annotations

import difflib
import hashlib
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from onionops.transport import POC_DIR

EXPECTED_ARCHIVE_SHA256 = "1ba58a3eedf49ed5a87930255c6a0e755870eda1500ddf33d17769dab8d5827f"

# Kept files relative to EndGame repo root that must be diffed line-by-line
KEPT_REL_PATHS: tuple[str, ...] = (
    "nginx.conf",
    "site.conf",
    "endgame.config",
    "limits.conf",
    "sysctl.conf",
    "torrc",
    "naxsi_core.rules",
    "naxsi_whitelist.rules",
    "lua/cap.lua",
    "resty/caphtml.lua",
    "resty/queue.html",
    "resty/cap_d.css",
    "sourcecode/captcha-source/Cargo.toml",
    "sourcecode/captcha-source/src/main.rs",
)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_extract(archive: Path, dest: Path) -> Path:
    dest_root = dest.resolve()
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                continue
            target = (dest_root / member.name).resolve()
            target.relative_to(dest_root)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                target.parent.mkdir(parents=True, exist_ok=True)
                src_f = tf.extractfile(member)
                if src_f is not None:
                    target.write_bytes(src_f.read())

    # Unwrap single top-level directory if present (e.g., EndGameV3/ or EndGame-master/)
    top = [p for p in dest_root.iterdir() if p.is_dir()]
    if len(top) == 1 and not (dest_root / "nginx.conf").is_file():
        return top[0]
    return dest_root


def verify_endgame_archive(
    archive: Path,
    *,
    sig: Path | None = None,
    keyring: Path | None = None,
    expected_sha256: str = EXPECTED_ARCHIVE_SHA256,
    kept_dir: Path | None = None,
    allow_sha_mismatch: bool = False,
    allow_unsigned: bool = False,
) -> dict[str, Any]:
    """Verify archive SHA-256, OpenPGP signature (required unless allow_unsigned=True), and diff all kept files."""
    archive = Path(archive).resolve()
    if not archive.is_file():
        raise FileNotFoundError(f"archive not found: {archive}")

    kept_root = Path(kept_dir).resolve() if kept_dir else (POC_DIR / "endgame" / "kept")
    if not kept_root.is_dir():
        raise FileNotFoundError(f"audited kept directory not found: {kept_root}")

    actual_sha = _sha256(archive)
    sha_ok = actual_sha.lower() == expected_sha256.lower()

    sig_checked = False
    sig_ok = False
    sig_detail = "skipped (--allow-unsigned)" if allow_unsigned else "missing --sig/--keyring (required for production gate)"
    if sig is not None or keyring is not None:
        if sig is None or keyring is None:
            raise ValueError("both --sig and --keyring must be provided together")
        sig_checked = True
        res = subprocess.run(
            ["gpgv", "--keyring", str(Path(keyring).resolve()), str(Path(sig).resolve()), str(archive)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        sig_ok = res.returncode == 0
        sig_detail = (res.stderr or res.stdout).strip()

    identical: list[str] = []
    missing_in_archive: list[str] = []
    missing_in_kept: list[str] = []
    diffs: dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="endgame-verify-") as tmp_str:
        extracted_root = _safe_extract(archive, Path(tmp_str))

        for rel in KEPT_REL_PATHS:
            arch_file = extracted_root / rel
            kept_file = kept_root / rel
            if not kept_file.is_file():
                missing_in_kept.append(rel)
                continue
            if not arch_file.is_file():
                missing_in_archive.append(rel)
                continue

            arch_bytes = arch_file.read_bytes()
            kept_bytes = kept_file.read_bytes()
            if arch_bytes == kept_bytes:
                identical.append(rel)
            else:
                diff_lines = list(
                    difflib.unified_diff(
                        kept_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
                        arch_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
                        fromfile=f"audited/{rel}",
                        tofile=f"archive/{rel}",
                        n=3,
                    )
                )
                diffs[rel] = "".join(diff_lines)

    gate_passed = (
        (sha_ok or allow_sha_mismatch)
        and (sig_ok if sig_checked else allow_unsigned)
        and not missing_in_archive
        and not diffs
    )

    return {
        "gate_passed": gate_passed,
        "archive": str(archive),
        "actual_sha256": actual_sha,
        "expected_sha256": expected_sha256,
        "sha256_match": sha_ok,
        "sig_checked": sig_checked,
        "sig_ok": sig_ok,
        "sig_detail": sig_detail,
        "identical_files": identical,
        "missing_in_archive": missing_in_archive,
        "missing_in_kept": missing_in_kept,
        "changed_files": sorted(diffs.keys()),
        "diffs": diffs,
    }
