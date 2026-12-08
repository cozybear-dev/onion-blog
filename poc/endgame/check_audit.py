#!/usr/bin/env python3
"""Verify EndGame fetch, trim, and audit requirements (Task 9)."""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENDGAME_DIR = ROOT / "poc" / "endgame"
UPSTREAM_DIR = ENDGAME_DIR / "upstream"
KEPT_DIR = ENDGAME_DIR / "kept"
PINNED_FILE = ENDGAME_DIR / "PINNED_COMMIT"
MARKERS_FILE = ENDGAME_DIR / "markers.txt"
AUDIT_FILE = ROOT / "poc" / "audit" / "endgame.md"

FORBIDDEN_PATHS = (
    "sourcecode/gobalance",
    "tor-patch",
    "i2pd.conf",
    "tunnels.conf",
    "torrc2",
    "torrc3",
)

REQUIRED_HEADINGS = (
    "## Cookie scheme",
    "## Markers",
    "## nginx + Lua source",
    "## Third-party components",
    "## Removed files",
    "## Signed-archive comparison (production gate)",
)

SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def fail(reason: str) -> int:
    print(f"FAIL check_audit: {reason}")
    return 1


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_file_table(markdown: str) -> dict[str, str]:
    """Extract {path: sha256} rows from markdown tables in the audit note."""
    entries: dict[str, str] = {}
    for line in markdown.splitlines():
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = [c.strip().strip("`").strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 2:
            continue
        path_cell, hash_cell = cells[0], cells[1].lower()
        if not path_cell or path_cell.lower() in {"path", "file"}:
            continue
        if set(path_cell) <= {"-", ":"}:
            continue
        if SHA256_RE.match(hash_cell):
            if path_cell in entries:
                raise ValueError(f"duplicate audit table row for {path_cell}")
            entries[path_cell] = hash_cell
    return entries


def main() -> int:
    # 1. PINNED_COMMIT check
    if not PINNED_FILE.is_file():
        return fail(f"missing {PINNED_FILE}")
    pinned = PINNED_FILE.read_text(encoding="utf-8").strip()
    if not SHA1_RE.match(pinned):
        return fail(f"PINNED_COMMIT is not 40 lowercase hex chars: {pinned!r}")

    if not UPSTREAM_DIR.is_dir():
        return fail(f"missing upstream clone directory {UPSTREAM_DIR}")
    if (UPSTREAM_DIR / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(UPSTREAM_DIR), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return fail(f"git rev-parse HEAD failed: {proc.stderr.strip()}")
        head = proc.stdout.strip()
    else:
        vendored_file = UPSTREAM_DIR / ".vendored-commit"
        if not vendored_file.is_file():
            return fail(f"missing {vendored_file} in vendored upstream directory")
        head = vendored_file.read_text(encoding="utf-8").strip()
    if head != pinned:
        return fail(f"upstream HEAD {head} != PINNED_COMMIT {pinned}")

    # 2. Kept directory and forbidden files check
    if not KEPT_DIR.is_dir():
        return fail(f"missing kept directory {KEPT_DIR}")
    for forbidden in FORBIDDEN_PATHS:
        target = KEPT_DIR / forbidden
        if target.exists() or target.is_symlink():
            return fail(f"forbidden path exists under kept/: {forbidden}")

    kept_files: list[Path] = sorted(
        p for p in KEPT_DIR.rglob("*") if p.is_file() or p.is_symlink()
    )
    if not kept_files:
        return fail("kept/ contains no files")

    for p in kept_files:
        rel = p.relative_to(KEPT_DIR).as_posix()
        parts = set(p.relative_to(KEPT_DIR).parts)
        for forbidden in FORBIDDEN_PATHS:
            if rel == forbidden or rel.startswith(forbidden + "/") or forbidden in parts:
                return fail(f"forbidden file present under kept/: {rel}")

    # 3. Audit note headings and file table check
    if not AUDIT_FILE.is_file():
        return fail(f"missing audit note {AUDIT_FILE}")
    audit_text = AUDIT_FILE.read_text(encoding="utf-8")
    lines = {line.strip() for line in audit_text.splitlines()}
    for heading in REQUIRED_HEADINGS:
        if heading not in lines:
            return fail(f"missing required heading in audit note: {heading!r}")

    try:
        table = parse_file_table(audit_text)
    except ValueError as exc:
        return fail(str(exc))

    for p in kept_files:
        rel = p.relative_to(KEPT_DIR).as_posix()
        actual_hash = sha256_file(p)
        recorded_hash = table.get(rel)
        if recorded_hash is None:
            return fail(f"kept file missing from audit table: {rel}")
        if recorded_hash != actual_hash:
            return fail(
                f"sha256 mismatch for {rel}: table={recorded_hash} actual={actual_hash}"
            )

    # 4. markers.txt check
    if not MARKERS_FILE.is_file():
        return fail(f"missing {MARKERS_FILE}")
    markers: dict[str, str] = {}
    for raw in MARKERS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            markers[k.strip()] = v.strip()
    for key in ("queue", "captcha"):
        if not markers.get(key):
            return fail(f"markers.txt missing non-empty '{key}:' entry")

    print("PASS check_audit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
