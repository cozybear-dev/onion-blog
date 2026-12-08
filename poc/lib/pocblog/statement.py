"""Signed blog address statements (stdlib-only + gpgv subprocess)."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

_HEADER = "blog-address-statement v1"
_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")
_ISSUED_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class StatementError(Exception):
    """Raised when an address statement is malformed or fails signature verification."""


@dataclass(frozen=True)
class Statement:
    issued: str
    current: str
    backup: str
    supersedes: str | None
    serial: int | None = None
    valid_until: str | None = None


def _validate_issued(issued: str, field: str = "issued") -> datetime:
    if not isinstance(issued, str) or _ISSUED_RE.fullmatch(issued) is None:
        raise StatementError(f"invalid UTC {field} timestamp: {issued!r}")
    try:
        return datetime.strptime(issued, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise StatementError(f"invalid calendar timestamp for {field}: {issued!r}") from exc


def _validate_onion(addr: str, field: str) -> None:
    if not isinstance(addr, str) or _ONION_RE.fullmatch(addr) is None:
        raise StatementError(f"invalid {field} onion address: {addr!r}")


def _validate_statement(st: Statement) -> None:
    issued_dt = _validate_issued(st.issued, "issued")
    _validate_onion(st.current, "current")
    _validate_onion(st.backup, "backup")
    if st.current == st.backup:
        raise StatementError("current and backup onion addresses must differ")
    if st.supersedes is not None:
        _validate_onion(st.supersedes, "supersedes")
    if st.serial is not None:
        if isinstance(st.serial, bool) or not isinstance(st.serial, int) or st.serial <= 0:
            raise StatementError(f"invalid statement serial: {st.serial!r}")
    if st.valid_until is not None:
        until_dt = _validate_issued(st.valid_until, "valid-until")
        if until_dt <= issued_dt:
            raise StatementError("valid-until must be strictly after issued")


def render_statement(st: Statement) -> str:
    """Render *st* in canonical `blog-address-statement v1` text format."""
    _validate_statement(st)
    sup = "none" if st.supersedes is None else st.supersedes
    lines = [
        _HEADER,
        f"issued: {st.issued}",
    ]
    if st.serial is not None:
        lines.append(f"serial: {st.serial}")
    if st.valid_until is not None:
        lines.append(f"valid-until: {st.valid_until}")
    lines.extend(
        [
            f"current: {st.current}",
            f"backup: {st.backup}",
            f"supersedes: {sup}",
        ]
    )
    return "\n".join(lines) + "\n"


def parse_statement(text: str) -> Statement:
    """Strictly parse a `blog-address-statement v1` document (with optional serial/valid-until)."""
    if not isinstance(text, str):
        raise StatementError(f"statement text must be str, got {type(text).__name__}")

    normalized = text.replace("\r\n", "\n")
    if "\r" in normalized:
        raise StatementError("unexpected carriage return in statement")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]

    lines = normalized.split("\n")
    if len(lines) < 5 or len(lines) > 7:
        raise StatementError(f"expected 5 to 7 lines, got {len(lines)}")

    if lines[0] != _HEADER:
        raise StatementError(f"unexpected header: {lines[0]!r}")

    allowed_order = ("issued", "serial", "valid-until", "current", "backup", "supersedes")
    required_keys = ("issued", "current", "backup", "supersedes")
    values: dict[str, str] = {}
    last_idx = -1
    for line in lines[1:]:
        if ": " not in line:
            raise StatementError(f"malformed statement line: {line!r}")
        key, val = line.split(": ", 1)
        if key not in allowed_order:
            raise StatementError(f"unexpected statement field: {key!r}")
        idx = allowed_order.index(key)
        if idx <= last_idx:
            raise StatementError(f"out-of-order or duplicate statement field: {key!r}")
        last_idx = idx
        values[key] = val

    for req in required_keys:
        if req not in values:
            raise StatementError(f"missing required statement field: {req!r}")

    sup_raw = values["supersedes"]
    supersedes = None if sup_raw == "none" else sup_raw

    serial: int | None = None
    if "serial" in values:
        if not values["serial"].isdigit():
            raise StatementError(f"invalid statement serial: {values['serial']!r}")
        serial = int(values["serial"])

    st = Statement(
        issued=values["issued"],
        current=values["current"],
        backup=values["backup"],
        supersedes=supersedes,
        serial=serial,
        valid_until=values.get("valid-until"),
    )
    _validate_statement(st)
    return st


def verify_statement(
    asc: Path,
    keyring: Path,
    *,
    now_utc: datetime | None = None,
    min_serial: int | None = None,
) -> Statement:
    """Verify a clear-signed address statement with `gpgv` and parse only signed plaintext."""
    asc = Path(asc)
    keyring = Path(keyring)

    if not asc.is_file():
        raise StatementError(f"statement file does not exist: {asc}")
    if not keyring.is_file():
        raise StatementError(f"keyring file does not exist: {keyring}")

    try:
        proc = subprocess.run(
            ["gpgv", "--keyring", str(keyring.resolve()), "--output", "-", str(asc)],
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StatementError(f"failed to run gpgv: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise StatementError(
            f"gpgv signature verification failed (exit {proc.returncode}): {detail}"
        )

    try:
        signed_text = proc.stdout.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StatementError(f"verified statement is not valid UTF-8: {exc}") from exc

    st = parse_statement(signed_text)
    if min_serial is not None:
        if st.serial is None or st.serial < min_serial:
            raise StatementError(f"statement replay rejected: serial {st.serial!r} < required {min_serial}")
    if now_utc is not None and st.valid_until is not None:
        until_dt = datetime.strptime(st.valid_until, "%Y-%m-%dT%H:%M:%SZ")
        cmp_now = now_utc.replace(tzinfo=None)
        if cmp_now > until_dt:
            raise StatementError(f"statement expired: valid-until {st.valid_until} < {cmp_now.isoformat()}Z")
    return st
