"""Tests for the operator content build pipeline (publish.py)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, "/opt/op")

from pocblog.leakcheck import find_secrets, find_site_leaks
from publish import PublishRefused, build_site

SITE_SRC = Path("/opt/op/site")
FIXED_SDE = 1764201600  # 2025-11-27T00:00:00Z


def test_build_output_has_no_leaks(tmp_path: Path) -> None:
    # Sanity check: the source image intentionally carries EXIF before the build.
    src_img_findings = find_site_leaks(SITE_SRC / "static" / "img")
    assert any(
        f.path == "test.jpg" and f.kind == "image-metadata" for f in src_img_findings
    ), f"Expected EXIF on source test.jpg, got {src_img_findings}"

    out = tmp_path / "public"
    result = build_site(SITE_SRC, out, FIXED_SDE)
    assert result == out
    assert out.is_dir()

    assert find_secrets(out) == []
    assert find_site_leaks(out) == []

    built_img = out / "img" / "test.jpg"
    assert built_img.is_file()
    raw = built_img.read_bytes()
    assert raw.startswith(b"\xff\xd8")
    assert b"Exif\x00\x00" not in raw
    assert find_site_leaks(built_img.parent) == []


def test_build_is_utc_and_has_no_generator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Even if the calling environment has a non-UTC TZ, build_site must force UTC.
    monkeypatch.setenv("TZ", "America/New_York")

    out = tmp_path / "public"
    build_site(SITE_SRC, out, FIXED_SDE)

    html_files = sorted(out.rglob("*.html"))
    assert html_files, "Expected generated HTML files"

    time_datetimes: list[str] = []
    for html_path in html_files:
        text = html_path.read_text(encoding="utf-8")
        lower = text.lower()
        assert 'name="generator"' not in lower, f"Generator meta found in {html_path}"
        assert "name='generator'" not in lower, f"Generator meta found in {html_path}"
        assert "<script" not in lower, f"<script> found in {html_path}"
        for match in re.finditer(r'<time\b[^>]*\bdatetime="([^"]+)"', text):
            time_datetimes.append(match.group(1))

    assert time_datetimes, "Expected at least one <time datetime=...> element"
    for dt in time_datetimes:
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", dt) or dt.endswith("Z"), (
            f"Non-UTC / unquantized datetime attribute: {dt!r}"
        )


def test_planted_tor_key_refuses(tmp_path: Path) -> None:
    src = tmp_path / "site"
    shutil.copytree(SITE_SRC, src)

    # Plant a file starting with Tor's ed25519v1-secret header (generic filename
    # so detection specifically triggers tor-hs-secret, not only secret-filename).
    planted = src / "static" / "backup_blob.dat"
    planted.write_bytes(b"== ed25519v1-secret: type0 ==\x00\x00\x00" + bytes(range(64)))

    out = tmp_path / "public"
    with pytest.raises(PublishRefused) as exc_info:
        build_site(src, out, FIXED_SDE)

    assert any(f.kind == "tor-hs-secret" for f in exc_info.value.findings)
    assert not out.exists(), "Refused build must not leave an output directory behind"

    # Also verify CLI exits 2 and leaves no output directory behind.
    proc = subprocess.run(
        [
            sys.executable,
            "/opt/op/publish.py",
            "--src",
            str(src),
            "--out",
            str(out),
            "--sde",
            str(FIXED_SDE),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert "tor-hs-secret" in proc.stderr
    assert not out.exists()


def test_planted_pem_in_post_refuses(tmp_path: Path) -> None:
    src = tmp_path / "site"
    shutil.copytree(SITE_SRC, src)

    post = src / "content" / "posts" / "first-post.md"
    post.write_text(
        post.read_text(encoding="utf-8")
        + "\n```text\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\n```\n",
        encoding="utf-8",
    )

    out = tmp_path / "public"
    with pytest.raises(PublishRefused) as exc_info:
        build_site(src, out, FIXED_SDE)

    assert any(f.kind == "pem-private-key" for f in exc_info.value.findings)
    assert not out.exists(), "Refused build must not leave an output directory behind"


def test_source_md_copied_per_post(tmp_path: Path) -> None:
    out = tmp_path / "public"
    build_site(SITE_SRC, out, FIXED_SDE)

    posts = sorted((SITE_SRC / "content" / "posts").glob("*.md"))
    assert len(posts) >= 2

    for post_md in posts:
        if post_md.name == "_index.md":
            continue
        post_dir = out / "posts" / post_md.stem.lower()
        assert (post_dir / "index.html").is_file(), f"Missing rendered post {post_dir}"
        copied_md = post_dir / "source.md"
        assert copied_md.is_file(), f"Missing source.md at {copied_md}"
        assert copied_md.read_bytes() == post_md.read_bytes()

        # Verify rendered post links to source.md and source.md.asc
        html = (post_dir / "index.html").read_text(encoding="utf-8")
        assert "source.md" in html
        assert "source.md.asc" in html

    # Verify site also renders /verify/ and nav links to keys/address statement
    assert (out / "verify" / "index.html").is_file()
    index_html = (out / "index.html").read_text(encoding="utf-8")
    for expected_href in (
        "/verify/",
        "/keys/identity.asc",
        "/keys/content.asc",
        "/address.txt.asc",
    ):
        assert expected_href in index_html
