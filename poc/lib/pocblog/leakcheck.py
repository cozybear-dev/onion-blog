"""Stdlib-only secret and static-site leak checks."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path


@dataclass(frozen=True)
class Finding:
    path: str
    kind: str
    detail: str


_SECRET_EXACT_NAMES = frozenset(
    {
        "id_rsa",
        "id_ed25519",
        "hs_ed25519_secret_key",
        "private-keys-v1.d",
    }
)

_ARCHIVE_SUFFIXES = frozenset({".zip", ".gz", ".tar", ".tgz", ".xz", ".bz2", ".zst", ".rar", ".7z"})
# C8-L1: explicit allowlist of static-site file suffixes whose metadata is verified/stripped;
# any other file type (.svg, .pdf, .heic, .avif, .tiff, .mp4, .mov, .mp3, etc.) is refused.
_ALLOWED_SITE_SUFFIXES = frozenset({
    ".html", ".htm", ".css", ".txt", ".xml", ".md", ".asc", ".sig", ".json",
    ".jpg", ".jpeg", ".png", ".webp", ".gif",
})

_SECRET_BYTE_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    (
        "pem-private-key",
        re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    (
        "pgp-private-key",
        re.compile(rb"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
    ),
    (
        "tor-hs-secret",
        re.compile(rb"== ed25519v1-secret: type0 =="),
    ),
    (
        "tor-hs-secret-b64",
        re.compile(rb"PT0gZWQyNTUxOXYxLXNlY3JldDogdHlwZTAgPT0"),
    ),
    (
        "tor-ed25519-v3-key",
        re.compile(rb"ED25519-V3:[A-Za-z0-9+/=]{40,}"),
    ),
    (
        "tor-client-auth-private",
        re.compile(rb"(?m)^[ \t]*[a-z2-7]{56}:descriptor:x25519:", re.IGNORECASE),
    ),
    (
        "endgame-secret",
        re.compile(rb"(?m)^[ \t]*(KEY|SALT)[ \t]*="),
    ),
)

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_META_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\"\s;>]+)", re.IGNORECASE)

_ON_EVENT_ATTR_RE = re.compile(r"^on[a-z]+$")
_CSS_URL_RE = re.compile(
    r"url\(\s*(?:'([^']*)'|\"([^\"]*)\"|([^)\s'\"]+))\s*\)",
    re.IGNORECASE,
)
_CSS_IMPORT_STR_RE = re.compile(
    r"@import\s+(?:'([^']*)'|\"([^\"]*)\")",
    re.IGNORECASE,
)
_ISO_DATETIME_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?P<tz>[Zz]|[+-]\d{2}(?::?\d{2})?)?(?![0-9A-Za-z:+-])"
)

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_METADATA_CHUNKS = frozenset({b"eXIf", b"tEXt", b"iTXt", b"zTXt", b"tIME"})
_WEBP_METADATA_CHUNKS = frozenset({b"EXIF", b"XMP "})
_JPEG_APP1_METADATA_PREFIXES = (
    (b"Exif\x00\x00", "JPEG APP1 Exif"),
    (b"http://ns.adobe.com/xap/1.0/\x00", "JPEG APP1 XMP"),
    (b"http://ns.adobe.com/xmp/extension/\x00", "JPEG APP1 Extended XMP"),
)

_ASCII_CTRL_AND_WS = "".join(chr(c) for c in range(0x21))


def _is_secret_filename(name: str) -> bool:
    if name in _SECRET_EXACT_NAMES:
        return True
    lower = name.lower()
    if lower.endswith(".auth_private") or lower.endswith(".key"):
        return True
    if lower.startswith("secring."):
        return True
    return False


def find_secrets(root: Path) -> list[Finding]:
    """Scan every file under *root* as raw bytes for secret material and disallowed files."""
    root = Path(root)
    findings: list[Finding] = []

    for entry in sorted(root.rglob("*")):
        rel = entry.relative_to(root).as_posix()
        name = entry.name

        if _is_secret_filename(name):
            findings.append(
                Finding(path=rel, kind="secret-filename", detail=f"disallowed name: {name}")
            )

        if entry.is_dir():
            continue

        if entry.suffix.lower() in _ARCHIVE_SUFFIXES:
            findings.append(
                Finding(
                    path=rel,
                    kind="archive-not-allowed",
                    detail=f"archive extension not allowed: {entry.suffix}",
                )
            )

        if entry.is_symlink() or not entry.is_file():
            continue

        data = entry.read_bytes()
        # M9: detect binary (non-armored) OpenPGP secret-key packet headers (tag 5: old 0x94-0x97, new 0xc5).
        if len(data) >= 8 and data[0] in {0x94, 0x95, 0x96, 0x97, 0xC5}:
            # Check valid PGP v4 secret key version byte (0x04) at packet body start (offset 2..5).
            if 0x04 in data[2:6]:
                findings.append(
                    Finding(
                        path=rel,
                        kind="pgp-binary-secret-key",
                        detail="binary OpenPGP secret-key packet header detected",
                    )
                )

        for kind, pattern in _SECRET_BYTE_PATTERNS:
            match = pattern.search(data)
            if match is not None:
                snippet = match.group(0).decode("ascii", errors="replace").strip()
                findings.append(
                    Finding(path=rel, kind=kind, detail=f"matched {snippet!r}")
                )

    return findings


def _is_external_url(raw: str) -> bool:
    u = raw.strip().strip("\"'").strip()
    lower = u.lower()
    return (
        lower.startswith("http://")
        or lower.startswith("https://")
        or lower.startswith("//")
    )


def _is_javascript_url(raw: str) -> bool:
    stripped = raw.lstrip(_ASCII_CTRL_AND_WS).lower()
    return stripped.startswith("javascript:")


def _scan_css_external_urls(rel: str, css_text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in _CSS_URL_RE.finditer(css_text):
        url = match.group(1) or match.group(2) or match.group(3) or ""
        if _is_external_url(url):
            findings.append(
                Finding(path=rel, kind="external-resource", detail=f"CSS url({url})")
            )
    for match in _CSS_IMPORT_STR_RE.finditer(css_text):
        url = match.group(1) or match.group(2) or ""
        if _is_external_url(url):
            findings.append(
                Finding(path=rel, kind="external-resource", detail=f"CSS @import {url!r}")
            )
    return findings


class _SiteHTMLParser(HTMLParser):
    def __init__(self, rel: str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel = rel
        self.findings: list[Finding] = []
        self._in_style = False
        self._style_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            self.findings.append(
                Finding(path=self.rel, kind="javascript", detail="<script> tag")
            )
        elif tag == "style":
            self._in_style = True
            self._style_chunks.clear()

        if tag == "meta":
            attrs_map = {a: (v or "") for a, v in attrs}
            if attrs_map.get("name", "").strip().lower() == "generator":
                self.findings.append(
                    Finding(
                        path=self.rel,
                        kind="generator-meta",
                        detail='<meta name="generator">',
                    )
                )
            if attrs_map.get("http-equiv", "").strip().lower() == "refresh":
                m_ref = _META_REFRESH_URL_RE.search(attrs_map.get("content", ""))
                if m_ref and _is_external_url(m_ref.group(1)):
                    self.findings.append(
                        Finding(
                            path=self.rel,
                            kind="external-resource",
                            detail=f'<meta http-equiv="refresh" url={m_ref.group(1)!r}>',
                        )
                    )

        for attr, val in attrs:
            if _ON_EVENT_ATTR_RE.fullmatch(attr):
                self.findings.append(
                    Finding(
                        path=self.rel,
                        kind="javascript",
                        detail=f"inline event attribute {attr!r} on <{tag}>",
                    )
                )

            if val is None:
                continue

            if _is_javascript_url(val):
                self.findings.append(
                    Finding(
                        path=self.rel,
                        kind="javascript",
                        detail=f"javascript: URL in {attr!r} on <{tag}>",
                    )
                )

            if attr == "src" and _is_external_url(val):
                self.findings.append(
                    Finding(
                        path=self.rel,
                        kind="external-resource",
                        detail=f"<{tag} src={val!r}>",
                    )
                )
            elif attr == "srcset":
                for candidate in val.split(","):
                    tokens = candidate.strip().split()
                    if tokens and _is_external_url(tokens[0]):
                        self.findings.append(
                            Finding(
                                path=self.rel,
                                kind="external-resource",
                                detail=f"<{tag} srcset> external URL {tokens[0]!r}",
                            )
                        )
            elif tag in {"link", "base"} and attr == "href" and _is_external_url(val):
                self.findings.append(
                    Finding(
                        path=self.rel,
                        kind="external-resource",
                        detail=f"<{tag} href={val!r}>",
                    )
                )
            elif attr == "xlink:href" and _is_external_url(val):
                self.findings.append(
                    Finding(
                        path=self.rel,
                        kind="external-resource",
                        detail=f"<{tag} xlink:href={val!r}>",
                    )
                )
            elif attr == "style":
                self.findings.extend(_scan_css_external_urls(self.rel, val))

            if attr in {"datetime", "content"}:
                for match in _ISO_DATETIME_RE.finditer(val):
                    tz = match.group("tz")
                    if tz not in {"Z", "+00:00"}:
                        self.findings.append(
                            Finding(
                                path=self.rel,
                                kind="non-utc-timestamp",
                                detail=f"{attr}={match.group(0)!r}",
                            )
                        )

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self._style_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "style" and self._in_style:
            self._flush_style()

    def close(self) -> None:
        super().close()
        if self._in_style:
            self._flush_style()

    def _flush_style(self) -> None:
        self._in_style = False
        if self._style_chunks:
            self.findings.extend(
                _scan_css_external_urls(self.rel, "".join(self._style_chunks))
            )
            self._style_chunks.clear()


def _check_jpeg_metadata(rel: str, data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    pos = 2
    n = len(data)
    while pos + 1 < n:
        if data[pos] != 0xFF:
            break
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1

        if marker == 0xD9 or marker == 0xDA:
            # EOI or Start of Scan
            break
        if marker == 0x00 or marker == 0x01 or marker == 0xD8 or (0xD0 <= marker <= 0xD7):
            continue

        if pos + 2 > n:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2:
            break

        payload = data[pos + 2 : pos + seg_len]
        if marker == 0xE1:
            for prefix, label in _JPEG_APP1_METADATA_PREFIXES:
                if payload.startswith(prefix):
                    findings.append(
                        Finding(path=rel, kind="image-metadata", detail=label)
                    )
                    break
        elif marker == 0xED:
            findings.append(
                Finding(path=rel, kind="image-metadata", detail="JPEG APP13 Photoshop/IPTC segment")
            )
        elif marker == 0xFE:
            findings.append(
                Finding(path=rel, kind="image-metadata", detail="JPEG COM comment segment")
            )

        pos += seg_len

    return findings


def _check_png_metadata(rel: str, data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    pos = len(_PNG_SIGNATURE)
    n = len(data)
    while pos + 8 <= n:
        chunk_len = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        if chunk_type in _PNG_METADATA_CHUNKS:
            findings.append(
                Finding(
                    path=rel,
                    kind="image-metadata",
                    detail=f"PNG {chunk_type.decode('ascii')} chunk",
                )
            )
        pos += 8 + chunk_len + 4
        if chunk_type == b"IEND":
            break
    return findings


def _check_webp_metadata(rel: str, data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    pos = 12
    n = len(data)
    while pos + 8 <= n:
        fourcc = data[pos : pos + 4]
        chunk_size = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        if fourcc in _WEBP_METADATA_CHUNKS:
            findings.append(
                Finding(
                    path=rel,
                    kind="image-metadata",
                    detail=f"WebP {fourcc.decode('ascii').strip()} chunk",
                )
            )
        padded_size = chunk_size + (chunk_size & 1)
        pos += 8 + padded_size
    return findings


def _check_gif_metadata(rel: str, data: bytes) -> list[Finding]:
    """Flag GIF Comment (0x21 0xFE) and XMP/Application (0x21 0xFF) metadata extensions (C9-L8)."""
    findings: list[Finding] = []
    if b"\x21\xfe" in data:
        findings.append(Finding(path=rel, kind="image-metadata", detail="GIF comment extension (0x21 0xFE)"))
    if b"XMP DataXMP" in data or b"ICCRGBG1012" in data:
        findings.append(Finding(path=rel, kind="image-metadata", detail="GIF XMP/ICC application extension"))
    return findings


def _check_image_metadata(rel: str, data: bytes) -> list[Finding]:
    if data.startswith(b"\xff\xd8"):
        return _check_jpeg_metadata(rel, data)
    if data.startswith(_PNG_SIGNATURE):
        return _check_png_metadata(rel, data)
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return _check_webp_metadata(rel, data)
    if data.startswith((b"GIF87a", b"GIF89a")):
        return _check_gif_metadata(rel, data)
    return []


def find_site_leaks(public_dir: Path) -> list[Finding]:
    """Scan a built static site directory for external resources, JS, metadata, and non-UTC timestamps."""
    public_dir = Path(public_dir)
    findings: list[Finding] = []

    for entry in sorted(public_dir.rglob("*")):
        if entry.is_dir() or entry.is_symlink() or not entry.is_file():
            continue

        rel = entry.relative_to(public_dir).as_posix()
        suffix = entry.suffix.lower()

        if suffix in {".js", ".mjs"}:
            findings.append(
                Finding(path=rel, kind="javascript", detail=f"JavaScript file: {rel}")
            )
            continue

        if suffix not in _ALLOWED_SITE_SUFFIXES:
            findings.append(
                Finding(
                    path=rel,
                    kind="disallowed-file-type",
                    detail=f"file type {suffix or '(no suffix)'} is not on the static-site allowlist (unstripped metadata risk)",
                )
            )
            continue

        data = entry.read_bytes()
        findings.extend(_check_image_metadata(rel, data))

        if suffix in {".html", ".htm"}:
            parser = _SiteHTMLParser(rel)
            parser.feed(data.decode("utf-8", errors="replace"))
            parser.close()
            findings.extend(parser.findings)
        elif suffix == ".css":
            findings.extend(
                _scan_css_external_urls(rel, data.decode("utf-8", errors="replace"))
            )
        elif suffix == ".md":
            md_text = data.decode("utf-8", errors="replace")
            if _HTML_COMMENT_RE.search(md_text):
                findings.append(
                    Finding(path=rel, kind="markdown-comment", detail="HTML comment in published Markdown")
                )
            for match in _ISO_DATETIME_RE.finditer(md_text):
                tz = match.group("tz")
                if tz not in {"Z", "+00:00"}:
                    findings.append(
                        Finding(
                            path=rel,
                            kind="non-utc-timestamp",
                            detail=f"markdown timestamp={match.group(0)!r}",
                        )
                    )

    return findings
