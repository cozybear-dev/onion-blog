"""Tests for Tor v3 client-authorization X25519 key generation and formatting."""

from __future__ import annotations

import base64
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pocblog.clientauth import auth_file_line, auth_private_line, generate_keypair
from pocblog.leakcheck import find_secrets

_B32_52_RE = re.compile(r"^[A-Z2-7]{52}$")
_ONION_NO_SUFFIX = "a" * 56


def test_keypair_lengths_and_alphabet() -> None:
    pub1, priv1 = generate_keypair()
    pub2, priv2 = generate_keypair()

    for key in (pub1, priv1, pub2, priv2):
        assert isinstance(key, str)
        assert len(key) == 52
        assert _B32_52_RE.fullmatch(key) is not None
        assert "=" not in key

    assert pub1 != priv1
    assert priv1 != priv2
    assert pub1 != pub2

    assert auth_file_line(pub1) == f"descriptor:x25519:{pub1}"
    assert (
        auth_private_line(_ONION_NO_SUFFIX, priv1)
        == f"{_ONION_NO_SUFFIX}:descriptor:x25519:{priv1}"
    )

    with pytest.raises(ValueError):
        auth_file_line(pub1.lower())
    with pytest.raises(ValueError):
        auth_private_line(_ONION_NO_SUFFIX + ".onion", priv1)
    with pytest.raises(ValueError):
        auth_private_line(_ONION_NO_SUFFIX, priv1[:-1])


def test_pub_derives_from_priv() -> None:
    pub_b32, priv_b32 = generate_keypair()

    priv_raw = base64.b32decode(priv_b32 + "====")
    assert len(priv_raw) == 32

    derived_pub_raw = (
        X25519PrivateKey.from_private_bytes(priv_raw)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    derived_pub_b32 = base64.b32encode(derived_pub_raw).decode("ascii").rstrip("=")
    assert derived_pub_b32 == pub_b32


def test_private_line_is_flagged_by_leakcheck(tmp_path: Path) -> None:
    pub_b32, priv_b32 = generate_keypair()

    priv_dir = tmp_path / "priv"
    priv_dir.mkdir()
    (priv_dir / "notes.txt").write_text(
        auth_private_line(_ONION_NO_SUFFIX, priv_b32) + "\n",
        encoding="utf-8",
    )
    findings = find_secrets(priv_dir)
    assert any(f.kind == "tor-client-auth-private" for f in findings)

    pub_dir = tmp_path / "pub"
    pub_dir.mkdir()
    (pub_dir / "front1.auth").write_text(
        auth_file_line(pub_b32) + "\n",
        encoding="utf-8",
    )
    assert find_secrets(pub_dir) == []
