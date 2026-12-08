"""Tests for signed blog address statements."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from conftest import GpgKey
from pocblog.statement import (
    Statement,
    StatementError,
    parse_statement,
    render_statement,
    verify_statement,
)

ADDR_A = "a" * 56 + ".onion"
ADDR_B = "b" * 56 + ".onion"
ADDR_C = "c" * 56 + ".onion"
ADDR_FAKE = "d" * 56 + ".onion"
ISSUED_UTC = "2026-11-27T12:34:56Z"


def clearsign(key: GpgKey, text: str, dest: Path) -> Path:
    """Clear-sign *text* with *key* and write the armored output to *dest*."""
    env = os.environ.copy()
    env["GNUPGHOME"] = str(key.home)
    proc = subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--clearsign",
        ],
        input=text.encode("utf-8"),
        env=env,
        check=True,
        capture_output=True,
    )
    dest.write_bytes(proc.stdout)
    return dest


def test_render_parse_roundtrip() -> None:
    st_initial = Statement(
        issued=ISSUED_UTC,
        current=ADDR_A,
        backup=ADDR_B,
        supersedes=None,
    )
    rendered_initial = render_statement(st_initial)
    expected_initial = (
        "blog-address-statement v1\n"
        f"issued: {ISSUED_UTC}\n"
        f"current: {ADDR_A}\n"
        f"backup: {ADDR_B}\n"
        "supersedes: none\n"
    )
    assert rendered_initial == expected_initial
    assert parse_statement(rendered_initial) == st_initial
    assert parse_statement(rendered_initial.rstrip("\n")) == st_initial
    assert parse_statement(rendered_initial.replace("\n", "\r\n")) == st_initial

    st_moved = Statement(
        issued=ISSUED_UTC,
        current=ADDR_B,
        backup=ADDR_C,
        supersedes=ADDR_A,
    )
    rendered_moved = render_statement(st_moved)
    expected_moved = (
        "blog-address-statement v1\n"
        f"issued: {ISSUED_UTC}\n"
        f"current: {ADDR_B}\n"
        f"backup: {ADDR_C}\n"
        f"supersedes: {ADDR_A}\n"
    )
    assert rendered_moved == expected_moved
    assert parse_statement(rendered_moved) == st_moved


@pytest.mark.parametrize(
    "current,backup,supersedes",
    [
        ("a" * 55 + ".onion", ADDR_B, "none"),  # too short
        ("a" * 57 + ".onion", ADDR_B, "none"),  # too long
        ("A" * 56 + ".onion", ADDR_B, "none"),  # uppercase
        ("0" * 56 + ".onion", ADDR_B, "none"),  # invalid base32 char '0'
        ("1" * 56 + ".onion", ADDR_B, "none"),  # invalid base32 char '1'
        ("8" * 56 + ".onion", ADDR_B, "none"),  # invalid base32 char '8'
        ("a" * 56, ADDR_B, "none"),  # missing .onion suffix
        (ADDR_A, "bad.onion", "none"),  # bad backup
        (ADDR_A, ADDR_B, "not-an-onion"),  # bad supersedes
        (ADDR_A, ADDR_A, "none"),  # current == backup
    ],
)
def test_parse_rejects_bad_onion(current: str, backup: str, supersedes: str) -> None:
    text = (
        "blog-address-statement v1\n"
        f"issued: {ISSUED_UTC}\n"
        f"current: {current}\n"
        f"backup: {backup}\n"
        f"supersedes: {supersedes}\n"
    )
    with pytest.raises(StatementError):
        parse_statement(text)


@pytest.mark.parametrize(
    "bad_issued",
    [
        "2026-11-27T12:34:56+00:00",
        "2026-11-27T12:34:56+02:00",
        "2026-11-27T12:34:56-05:00",
        "2026-11-27T12:34:56",
        "2026-11-27T12:34:56z",
        "2026-11-27 12:34:56Z",
        "2026-11-27",
        "2026-02-30T12:34:56Z",
        "2026-13-01T00:00:00Z",
    ],
)
def test_parse_rejects_non_utc_issued(bad_issued: str) -> None:
    text = (
        "blog-address-statement v1\n"
        f"issued: {bad_issued}\n"
        f"current: {ADDR_A}\n"
        f"backup: {ADDR_B}\n"
        "supersedes: none\n"
    )
    with pytest.raises(StatementError):
        parse_statement(text)


def test_verify_statement_good_key(tmp_path: Path, gpg_key: GpgKey) -> None:
    st = Statement(
        issued=ISSUED_UTC,
        current=ADDR_B,
        backup=ADDR_C,
        supersedes=ADDR_A,
    )
    asc = clearsign(gpg_key, render_statement(st), tmp_path / "address.txt.asc")

    verified = verify_statement(asc, gpg_key.keyring)
    assert verified == st


def test_verify_statement_forged_key_rejected(
    tmp_path: Path,
    gpg_key: GpgKey,
    make_gpg_key,
) -> None:
    attacker_key = make_gpg_key("Attacker <evil@invalid>")
    st = Statement(
        issued=ISSUED_UTC,
        current=ADDR_FAKE,
        backup=ADDR_B,
        supersedes=ADDR_A,
    )
    forged_asc = clearsign(
        attacker_key,
        render_statement(st),
        tmp_path / "forged.txt.asc",
    )

    with pytest.raises(StatementError):
        verify_statement(forged_asc, gpg_key.keyring)

    # Tampering with a validly signed message must also be rejected.
    good_asc = clearsign(gpg_key, render_statement(st), tmp_path / "good.txt.asc")
    tampered = good_asc.read_text(encoding="utf-8").replace(ADDR_FAKE, ADDR_C, 1)
    tampered_asc = tmp_path / "tampered.txt.asc"
    tampered_asc.write_text(tampered, encoding="utf-8")
    with pytest.raises(StatementError):
        verify_statement(tampered_asc, gpg_key.keyring)


def test_text_outside_signature_ignored(tmp_path: Path, gpg_key: GpgKey) -> None:
    st = Statement(
        issued=ISSUED_UTC,
        current=ADDR_A,
        backup=ADDR_B,
        supersedes=None,
    )
    asc = clearsign(gpg_key, render_statement(st), tmp_path / "address.txt.asc")
    signed_block = asc.read_text(encoding="utf-8")

    wrapped = (
        f"blog-address-statement v1\n"
        f"current: {ADDR_FAKE}\n"
        f"{signed_block}"
        f"\ncurrent: {ADDR_FAKE}\n"
    )
    wrapped_asc = tmp_path / "wrapped.txt.asc"
    wrapped_asc.write_text(wrapped, encoding="utf-8")

    verified = verify_statement(wrapped_asc, gpg_key.keyring)
    assert verified == st
    assert verified.current == ADDR_A


def test_statement_serial_and_expiry_replay_protection(tmp_path: Path, gpg_key: GpgKey) -> None:
    """Regression test for Audit H10 (statement replay & expiry)."""
    from datetime import datetime, timezone

    st = Statement(
        issued="2026-11-27T00:00:00Z",
        current=ADDR_A,
        backup=ADDR_B,
        supersedes=None,
        serial=3,
        valid_until="2027-02-25T00:00:00Z",
    )
    rendered = render_statement(st)
    assert "serial: 3\n" in rendered
    assert "valid-until: 2027-02-25T00:00:00Z\n" in rendered
    assert parse_statement(rendered) == st

    asc = clearsign(gpg_key, rendered, tmp_path / "serial.txt.asc")
    ok_now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert verify_statement(asc, gpg_key.keyring, now_utc=ok_now, min_serial=3) == st

    # Replay with older serial rejected
    with pytest.raises(StatementError):
        verify_statement(asc, gpg_key.keyring, now_utc=ok_now, min_serial=4)

    # Expired statement rejected
    expired_now = datetime(2027, 3, 1, tzinfo=timezone.utc)
    with pytest.raises(StatementError):
        verify_statement(asc, gpg_key.keyring, now_utc=expired_now)
