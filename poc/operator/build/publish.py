#!/usr/bin/env python3
"""Operator content build pipeline: Hugo build, metadata strip, and leak checks."""

from __future__ import annotations

import argparse
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

from pocblog.leakcheck import Finding, find_secrets, find_site_leaks

_IMAGE_SUFFIXES = frozenset({".jpg", ".jpeg", ".png", ".webp", ".gif"})
_ALLOWED_FM_KEYS = frozenset({"title", "date", "draft"})
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_DATE_LINE_RE = re.compile(r"^date\s*:\s*['\"]?(\d{4}-\d{2}-\d{2})(?:[Tt ]\d{2}:\d{2}(?::\d{2})?(Z|\+00:00)?)?['\"]?\s*$")
_NON_UTC_OFFSET_RE = re.compile(r"[+-](?!00:00)\d{2}:?\d{2}\b")


class PublishRefused(Exception):
    """Raised when secret material or site leaks are found before or after build."""

    def __init__(self, findings: list[Finding]) -> None:
        self.findings: list[Finding] = list(findings)
        summary = ", ".join(f"{f.kind}:{f.path}" for f in self.findings[:5])
        if len(self.findings) > 5:
            summary += f", ... (+{len(self.findings) - 5} more)"
        super().__init__(f"publish refused: {len(self.findings)} finding(s): {summary}")


def _strip_image_metadata(root: Path) -> None:
    images = [
        p
        for p in sorted(root.rglob("*"))
        if p.is_file() and not p.is_symlink() and p.suffix.lower() in _IMAGE_SUFFIXES
    ]
    if not images:
        return
    res = subprocess.run(
        ["mat2", "--inplace", *[str(p) for p in images]],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise RuntimeError(f"mat2 failed (exit {res.returncode}): {detail}")


def _sanitize_post_markdown(raw_text: str, rel_label: str) -> str:
    """H13: allowlist front-matter keys, enforce day/midnight UTC dates, and strip HTML comments."""
    normalized = raw_text.replace("\r\n", "\n")
    body = normalized
    fm_lines: list[str] = []

    if normalized.startswith("---\n"):
        end_idx = normalized.find("\n---\n", 4)
        if end_idx != -1:
            raw_fm = normalized[4:end_idx]
            body = normalized[end_idx + 5 :]
            for line in raw_fm.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or ":" not in stripped:
                    continue
                key = stripped.split(":", 1)[0].strip().lower()
                if key not in _ALLOWED_FM_KEYS:
                    continue
                if key == "date":
                    if _NON_UTC_OFFSET_RE.search(stripped):
                        raise PublishRefused(
                            [Finding(path=rel_label, kind="non-utc-timestamp", detail=f"non-UTC frontmatter date: {stripped}")]
                        )
                    m_date = _DATE_LINE_RE.match(stripped)
                    if m_date:
                        fm_lines.append(f"date: {m_date.group(1)}T00:00:00Z")
                        continue
                fm_lines.append(line)

    clean_body = _HTML_COMMENT_RE.sub("", body)
    if fm_lines:
        return "---\n" + "\n".join(fm_lines) + "\n---\n" + clean_body
    return clean_body


def _copy_post_sources(src: Path, out: Path) -> None:
    posts_src = src / "content" / "posts"
    if not posts_src.is_dir():
        return

    for md_file in sorted(posts_src.rglob("*.md")):
        if not md_file.is_file() or md_file.is_symlink() or md_file.name == "_index.md":
            continue
        rel = md_file.relative_to(posts_src)
        if md_file.name == "index.md":
            target_rel = rel.parent
        else:
            target_rel = rel.parent / md_file.stem

        rel_posix = target_rel.as_posix()
        candidates = [
            out / "posts" / rel_posix.lower(),
            out / "posts" / rel_posix,
        ]
        target_dir = next((d for d in candidates if d.is_dir()), None)
        if target_dir is None:
            continue
        sanitized = _sanitize_post_markdown(md_file.read_text(encoding="utf-8"), f"posts/{rel_posix}/source.md")
        (target_dir / "source.md").write_text(sanitized, encoding="utf-8")


def _normalize_mtimes(root: Path, sde: int) -> None:
    entries = list(root.rglob("*"))
    # Set file mtimes first, then directories deepest-first so directory mtimes stick.
    for p in entries:
        if p.is_file() and not p.is_symlink():
            os.utime(p, (sde, sde))
    dirs = sorted(
        (p for p in entries if p.is_dir() and not p.is_symlink()),
        key=lambda p: len(p.parts),
        reverse=True,
    )
    for d in dirs:
        os.utime(d, (sde, sde))
    os.utime(root, (sde, sde))


def build_site(src: Path, out: Path, source_date_epoch: int) -> Path:
    """Build Hugo site in UTC, strip image metadata, copy post Markdown, and check leaks."""
    src = Path(src)
    out = Path(out)
    sde = int(source_date_epoch)

    pre_findings = find_secrets(src)
    if pre_findings:
        raise PublishRefused(pre_findings)

    tmp_parent = out.parent if out.parent.is_dir() else Path(tempfile.gettempdir())
    tmp_out = Path(tempfile.mkdtemp(prefix=".publish-build-", dir=tmp_parent))
    try:
        env = os.environ.copy()
        env["TZ"] = "UTC"
        env["SOURCE_DATE_EPOCH"] = str(sde)

        res = subprocess.run(
            ["hugo", "--source", str(src), "--destination", str(tmp_out)],
            env=env,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            raise RuntimeError(f"hugo failed (exit {res.returncode}): {detail}")

        _strip_image_metadata(tmp_out)
        _copy_post_sources(src, tmp_out)
        _normalize_mtimes(tmp_out, sde)

        post_findings = find_secrets(tmp_out) + find_site_leaks(tmp_out)
        if post_findings:
            raise PublishRefused(post_findings)

        out.parent.mkdir(parents=True, exist_ok=True)
        if out.exists():
            shutil.rmtree(out)
        shutil.move(str(tmp_out), str(out))
    except BaseException:
        shutil.rmtree(tmp_out, ignore_errors=True)
        raise

    return out


def _stream_dir_tar(root: Path, sde: int, out_stream: io.BufferedIOBase) -> None:
    entries = sorted(
        root.rglob("*"),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    with tarfile.open(fileobj=out_stream, mode="w|", format=tarfile.GNU_FORMAT) as tf:
        for entry in entries:
            rel = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                raise RuntimeError(f"symlink not allowed in build output: {rel}")
            info = tarfile.TarInfo(name=rel)
            info.mtime = sde
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            if entry.is_dir():
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.size = 0
                tf.addfile(info)
            elif entry.is_file():
                data = entry.read_bytes()
                info.type = tarfile.REGTYPE
                info.mode = 0o644
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))


def _default_src() -> Path:
    work_site = Path("/work/site")
    if (work_site / "hugo.toml").is_file():
        return work_site
    return Path("/opt/op/site")


def _default_sde() -> int:
    env_sde = os.environ.get("SOURCE_DATE_EPOCH")
    if env_sde is not None and env_sde.strip():
        return int(env_sde)
    return (int(time.time()) // 86400) * 86400


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the static site with UTC timestamps, metadata stripping, and leak checks."
    )
    parser.add_argument(
        "--src",
        type=Path,
        default=None,
        help="Hugo site source directory (default: /work/site if present, else /opt/op/site)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("/work/public"),
        help="Output directory for built public site (default: /work/public)",
    )
    parser.add_argument(
        "--sde",
        type=int,
        default=None,
        help="SOURCE_DATE_EPOCH Unix timestamp (default: env or 00:00 UTC today)",
    )
    parser.add_argument(
        "--tar-stdout",
        action="store_true",
        help="Write a deterministic tar archive of the built output directory to stdout",
    )
    args = parser.parse_args(argv)

    src = args.src if args.src is not None else _default_src()
    sde = args.sde if args.sde is not None else _default_sde()

    try:
        built = build_site(src, args.out, sde)
    except PublishRefused as exc:
        for finding in exc.findings:
            print(
                f"{finding.kind}: {finding.path}: {finding.detail}",
                file=sys.stderr,
            )
        return 2

    if args.tar_stdout:
        _stream_dir_tar(built, sde, sys.stdout.buffer)
        sys.stdout.buffer.flush()
    else:
        print(str(built))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
