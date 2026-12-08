from __future__ import annotations

import struct
import zlib
from pathlib import Path

from pocblog.leakcheck import Finding, find_secrets, find_site_leaks


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _make_png(extra_chunks: list[tuple[bytes, bytes]] = ()) -> bytes:
    ihdr = b"\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
    parts = [b"\x89PNG\r\n\x1a\n", _png_chunk(b"IHDR", ihdr)]
    for ctype, payload in extra_chunks:
        parts.append(_png_chunk(ctype, payload))
    parts.append(_png_chunk(b"IEND", b""))
    return b"".join(parts)


def _make_jpeg(app1_payload: bytes | None = None) -> bytes:
    jfif = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    parts = [b"\xff\xd8", b"\xff\xe0", struct.pack(">H", 2 + len(jfif)), jfif]
    if app1_payload is not None:
        parts.extend([b"\xff\xe1", struct.pack(">H", 2 + len(app1_payload)), app1_payload])
    parts.append(b"\xff\xd9")
    return b"".join(parts)


def _make_webp(chunks: list[tuple[bytes, bytes]]) -> bytes:
    body_parts = [b"WEBP"]
    for fourcc, payload in chunks:
        pad = b"\x00" if len(payload) % 2 == 1 else b""
        body_parts.append(fourcc + struct.pack("<I", len(payload)) + payload + pad)
    body = b"".join(body_parts)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def test_clean_tree_has_no_findings(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text(
        """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Clean Site</title>
  <link rel="stylesheet" href="/css/style.css">
</head>
<body>
  <time datetime="2026-11-27T00:00:00Z">2026-11-27</time>
  <a href="https://example.org/reference">External reference link</a>
  <img src="/img/photo.png" srcset="/img/photo.png 1x, /img/photo2.png 2x" alt="clean">
</body>
</html>
""",
        encoding="utf-8",
    )
    css_dir = tmp_path / "css"
    css_dir.mkdir()
    (css_dir / "style.css").write_text(
        "@import '/css/base.css';\nbody { background: url(/img/photo.png); }\n",
        encoding="utf-8",
    )
    img_dir = tmp_path / "img"
    img_dir.mkdir()
    (img_dir / "photo.png").write_bytes(_make_png())
    (img_dir / "photo.jpg").write_bytes(_make_jpeg())
    (img_dir / "photo.webp").write_bytes(_make_webp([(b"VP8 ", b"\x00\x00\x00\x00")]))

    assert find_secrets(tmp_path) == []
    assert find_site_leaks(tmp_path) == []


def test_pem_and_pgp_private_keys_found(tmp_path: Path) -> None:
    (tmp_path / "tls.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\nMIIB...\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (tmp_path / "ssh_blob.txt").write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl...\n-----END OPENSSH PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (tmp_path / "gpg.asc").write_text(
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQ...\n-----END PGP PRIVATE KEY BLOCK-----\n",
        encoding="utf-8",
    )

    findings = find_secrets(tmp_path)
    assert all(isinstance(f, Finding) for f in findings)
    by_path = {(f.path, f.kind) for f in findings}
    assert ("tls.pem", "pem-private-key") in by_path
    assert ("ssh_blob.txt", "pem-private-key") in by_path
    assert ("gpg.asc", "pgp-private-key") in by_path


def test_find_secrets_detects_key_in_binary_and_crlf(tmp_path: Path) -> None:
    binary_blob = (
        b"\x00\xff\x10\x99randombytes"
        b"== ed25519v1-secret: type0 ==\x00\x00\x00"
        + bytes(range(64))
    )
    (tmp_path / "blob.bin").write_bytes(binary_blob)

    crlf_pem = (
        b"some header\r\n"
        b"-----BEGIN RSA PRIVATE KEY-----\r\n"
        b"MIIEowIBAAKCAQEA...\r\n"
        b"-----END RSA PRIVATE KEY-----\r\n"
    )
    (tmp_path / "windows.txt").write_bytes(crlf_pem)

    findings = find_secrets(tmp_path)
    by_path = {(f.path, f.kind) for f in findings}
    assert ("blob.bin", "tor-hs-secret") in by_path
    assert ("windows.txt", "pem-private-key") in by_path


def test_key_pasted_in_markdown_found(tmp_path: Path) -> None:
    posts = tmp_path / "content" / "posts"
    posts.mkdir(parents=True)
    (posts / "draft.md").write_text(
        "# Draft Post\n\n"
        "Oops, pasted a key into notes:\n\n"
        "```text\n"
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEE...\n"
        "-----END EC PRIVATE KEY-----\n"
        "```\n",
        encoding="utf-8",
    )

    findings = find_secrets(tmp_path)
    assert any(
        f.path == "content/posts/draft.md" and f.kind == "pem-private-key"
        for f in findings
    )


def test_client_auth_public_line_not_flagged(tmp_path: Path) -> None:
    pub_key = "A" * 52
    priv_key = "B" * 52
    onion_addr = "a" * 56

    pub_dir = tmp_path / "public_only"
    pub_dir.mkdir()
    (pub_dir / "authorized.auth").write_text(
        f"descriptor:x25519:{pub_key}\n",
        encoding="utf-8",
    )
    assert find_secrets(pub_dir) == []

    priv_dir = tmp_path / "with_private"
    priv_dir.mkdir()
    (priv_dir / "notes.txt").write_text(
        f"{onion_addr}:descriptor:x25519:{priv_key}\r\n",
        encoding="utf-8",
    )
    findings = find_secrets(priv_dir)
    assert any(
        f.path == "notes.txt" and f.kind == "tor-client-auth-private"
        for f in findings
    )


def test_secret_filenames_found(tmp_path: Path) -> None:
    names = [
        "id_rsa",
        "id_ed25519",
        "hs_ed25519_secret_key",
        "front1.auth_private",
        "secring.gpg",
        "master.key",
    ]
    for name in names:
        (tmp_path / name).write_text("placeholder", encoding="utf-8")

    priv_dir = tmp_path / ".gnupg" / "private-keys-v1.d"
    priv_dir.mkdir(parents=True)
    (priv_dir / "abcd.dat").write_bytes(b"opaque")

    findings = find_secrets(tmp_path)
    secret_name_paths = {f.path for f in findings if f.kind == "secret-filename"}
    for name in names:
        assert name in secret_name_paths
    assert ".gnupg/private-keys-v1.d" in secret_name_paths


def test_archives_flagged(tmp_path: Path) -> None:
    archives = ["backup.zip", "dump.gz", "site.tar", "old.7z", "bundle.TAR.GZ"]
    for name in archives:
        (tmp_path / name).write_bytes(b"not-real-archive-bytes")

    findings = find_secrets(tmp_path)
    flagged = {f.path for f in findings if f.kind == "archive-not-allowed"}
    assert flagged == set(archives)


def test_endgame_secret_found(tmp_path: Path) -> None:
    (tmp_path / "endgame.conf").write_text(
        "  KEY = supersecretvalue\r\nSALT=anothersalt\n",
        encoding="utf-8",
    )
    findings = find_secrets(tmp_path)
    assert any(
        f.path == "endgame.conf" and f.kind == "endgame-secret"
        for f in findings
    )


def test_external_resources_found_but_links_allowed(tmp_path: Path) -> None:
    # Plain <a href="https://..."> must be allowed.
    clean_dir = tmp_path / "links_only"
    clean_dir.mkdir()
    (clean_dir / "index.html").write_text(
        '<a href="https://example.com">ok</a>'
        '<a href="http://example.com">also ok</a>'
        '<a href="//example.com">still ok</a>',
        encoding="utf-8",
    )
    assert find_site_leaks(clean_dir) == []

    # External resources in HTML and CSS must all be flagged.
    cases = {
        "img_src.html": '<img src="https://cdn.example.com/a.png">',
        "img_proto_rel.html": '<img src="//cdn.example.com/a.png">',
        "srcset.html": '<img srcset="/ok.png 1x, http://cdn.example.com/b.png 2x">',
        "link_href.html": '<link rel="stylesheet" href="https://cdn.example.com/s.css">',
        "inline_style.html": '<div style="background: url(https://cdn.example.com/bg.png)"></div>',
        "style_tag.html": '<style>@import "//cdn.example.com/font.css";</style>',
        "ext_url.css": 'body { background-image: url("http://cdn.example.com/x.png"); }',
        "ext_import.css": "@import 'https://cdn.example.com/reset.css';",
    }
    for filename, content in cases.items():
        case_dir = tmp_path / f"case_{filename}"
        case_dir.mkdir()
        (case_dir / filename).write_text(content, encoding="utf-8")
        findings = find_site_leaks(case_dir)
        assert any(f.kind == "external-resource" for f in findings), (
            f"Expected external-resource in {filename}, got {findings}"
        )


def test_javascript_forms_found(tmp_path: Path) -> None:
    cases = {
        "script_tag.html": "<script>1+1</script>",
        "js_url.html": '<a href="  JavaScript:alert(1)">click</a>',
        "event_attr.html": '<img src="/a.png" OnError="alert(1)">',
        "app.js": "console.log('hi');",
    }
    for filename, content in cases.items():
        case_dir = tmp_path / f"js_{filename}"
        case_dir.mkdir()
        (case_dir / filename).write_text(content, encoding="utf-8")
        findings = find_site_leaks(case_dir)
        assert any(f.kind == "javascript" for f in findings), (
            f"Expected javascript in {filename}, got {findings}"
        )


def test_generator_meta_found(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text(
        '<html><head><meta name="Generator" content="Hugo 0.131.0"></head></html>',
        encoding="utf-8",
    )
    findings = find_site_leaks(tmp_path)
    assert any(f.kind == "generator-meta" for f in findings)


def test_image_metadata_png_webp_jpeg(tmp_path: Path) -> None:
    # Clean images produce no findings.
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "clean.jpg").write_bytes(_make_jpeg())
    (clean_dir / "clean.png").write_bytes(_make_png())
    (clean_dir / "clean.webp").write_bytes(_make_webp([(b"VP8 ", b"\x00\x01\x02")]))
    assert find_site_leaks(clean_dir) == []

    # Dirty fixtures for JPEG (Exif, XMP), PNG (eXIf, tEXt, iTXt, zTXt), WebP (EXIF, XMP ).
    dirty_images: dict[str, bytes] = {
        "jpeg_exif.jpg": _make_jpeg(b"Exif\x00\x00II*\x00\x08\x00\x00\x00"),
        "jpeg_xmp.jpg": _make_jpeg(b"http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta/>"),
        "png_exif.png": _make_png([(b"eXIf", b"II*\x00\x08\x00\x00\x00")]),
        "png_text.png": _make_png([(b"tEXt", b"Software\x00GIMP")]),
        "png_itxt.png": _make_png([(b"iTXt", b"Comment\x00\x00\x00\x00\x00secret")]),
        "png_ztxt.png": _make_png([(b"zTXt", b"Author\x00\x00" + zlib.compress(b"alice"))]),
        "webp_exif.webp": _make_webp([(b"VP8X", b"\x00" * 10), (b"EXIF", b"II*\x00\x08")]),
        "webp_xmp.webp": _make_webp([(b"VP8 ", b"\x00\x01\x02"), (b"XMP ", b"<x:xmpmeta/>")]),
    }
    for filename, data in dirty_images.items():
        case_dir = tmp_path / f"img_{filename}"
        case_dir.mkdir()
        (case_dir / filename).write_bytes(data)
        findings = find_site_leaks(case_dir)
        assert any(f.kind == "image-metadata" for f in findings), (
            f"Expected image-metadata in {filename}, got {findings}"
        )


def test_non_utc_timestamp_found_utc_allowed(tmp_path: Path) -> None:
    # UTC and date-only timestamps must be allowed.
    ok_dir = tmp_path / "utc_ok"
    ok_dir.mkdir()
    (ok_dir / "index.html").write_text(
        """<html><head>
        <meta property="article:published_time" content="2026-11-27T00:00:00Z">
        <meta property="article:modified_time" content="2026-11-27T00:00:00+00:00">
        <meta name="description" content="Plain text content">
        </head><body>
        <time datetime="2026-11-27T12:00:00Z">noon</time>
        <time datetime="2026-11-27T12:00:00+00:00">noon</time>
        <time datetime="2026-11-27">date only</time>
        </body></html>""",
        encoding="utf-8",
    )
    assert find_site_leaks(ok_dir) == []

    # Non-UTC offsets and naive datetimes must be flagged.
    bad_cases = {
        "plus_offset.html": '<time datetime="2026-11-27T14:30:00+02:00">t</time>',
        "minus_offset.html": '<time datetime="2026-11-27T14:30:00-05:00">t</time>',
        "compact_offset.html": '<meta property="article:published_time" content="2026-11-27T14:30:00+0100">',
        "minus_zero.html": '<meta property="article:published_time" content="2026-11-27T14:30:00-00:00">',
        "naive.html": '<time datetime="2026-11-27T14:30:00">t</time>',
    }
    for filename, html in bad_cases.items():
        case_dir = tmp_path / f"ts_{filename}"
        case_dir.mkdir()
        (case_dir / filename).write_text(html, encoding="utf-8")
        findings = find_site_leaks(case_dir)
        assert any(f.kind == "non-utc-timestamp" for f in findings), (
            f"Expected non-utc-timestamp in {filename}, got {findings}"
        )


def test_audit_m9_and_h13_expanded_checks(tmp_path: Path) -> None:
    """Regression test for Audit M9 (archives, binary PGP, ED25519-V3, SVG/PDF, PNG tIME, JPEG COM) and H13 (MD)."""
    sec_dir = tmp_path / "sec"
    sec_dir.mkdir()
    for arc in ("a.tgz", "b.xz", "c.bz2", "d.zst", "e.rar"):
        (sec_dir / arc).write_bytes(b"data")
    (sec_dir / "v3.txt").write_text("ED25519-V3:" + "A" * 80 + "\n", encoding="utf-8")
    (sec_dir / "b64.txt").write_text("PT0gZWQyNTUxOXYxLXNlY3JldDogdHlwZTAgPT0=\n", encoding="utf-8")
    (sec_dir / "sec.gpg").write_bytes(b"\x95\x01\x00\x04\x00\x00\x00\x00secret")
    sec_findings = find_secrets(sec_dir)
    sec_kinds = {f.kind for f in sec_findings}
    assert "archive-not-allowed" in sec_kinds
    assert "tor-ed25519-v3-key" in sec_kinds
    assert "tor-hs-secret-b64" in sec_kinds
    assert "pgp-binary-secret-key" in sec_kinds

    site_dir = tmp_path / "site"
    site_dir.mkdir()
    (site_dir / "diagram.svg").write_text("<svg></svg>", encoding="utf-8")
    (site_dir / "doc.pdf").write_bytes(b"%PDF-1.4")
    (site_dir / "time.png").write_bytes(_make_png([(b"tIME", b"\x07\xea\x01\x01\x00\x00\x00")]))
    (site_dir / "post.md").write_text("---\ndate: 2026-11-27T14:00:00+02:00\n---\n<!-- private note -->\n", encoding="utf-8")
    (site_dir / "ref.html").write_text('<meta http-equiv="refresh" content="0;url=https://evil.example/">', encoding="utf-8")
    site_findings = find_site_leaks(site_dir)
    site_kinds = {f.kind for f in site_findings}
    assert "disallowed-file-type" in site_kinds
    assert "image-metadata" in site_kinds
    assert "markdown-comment" in site_kinds
    assert "non-utc-timestamp" in site_kinds
    assert "external-resource" in site_kinds


def test_c8_l1_media_suffix_allowlist_refuses_unstripped_formats(tmp_path: Path) -> None:
    """C8-L1 / C9-L8: HEIC, AVIF, TIFF, MP4, MOV, MP3, ICO & GIF comments must all be refused."""
    site_dir = tmp_path / "site"
    site_dir.mkdir()
    for bad in ("photo.heic", "pic.avif", "scan.tiff", "clip.mp4", "vid.mov", "voice.mp3", "favicon.ico"):
        (site_dir / bad).write_bytes(b"fake-media-bytes")
    (site_dir / "comment.gif").write_bytes(b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x21\xfe\x04test\x00\x3b")
    findings = find_site_leaks(site_dir)
    flagged = {f.path for f in findings if f.kind == "disallowed-file-type"}
    assert flagged == {"photo.heic", "pic.avif", "scan.tiff", "clip.mp4", "vid.mov", "voice.mp3", "favicon.ico"}
    assert any(f.path == "comment.gif" and f.kind == "image-metadata" for f in findings)
