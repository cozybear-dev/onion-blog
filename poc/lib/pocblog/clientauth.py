"""Tor v3 onion service client-authorization (X25519) keypair generation and formatting."""

from __future__ import annotations

import base64
import re

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

_B32_KEY_RE = re.compile(r"^[A-Z2-7]{52}$")
_ONION_NO_SUFFIX_RE = re.compile(r"^[a-z2-7]{56}$")


def _encode_key_b32(raw: bytes) -> str:
    if len(raw) != 32:
        raise ValueError(f"expected 32-byte X25519 key, got {len(raw)} bytes")
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _validate_b32_key(key: str, label: str) -> None:
    if not isinstance(key, str) or _B32_KEY_RE.fullmatch(key) is None:
        raise ValueError(f"invalid {label} key: expected 52 uppercase base32 chars")


def generate_keypair() -> tuple[str, str]:
    """Generate a Tor v3 X25519 client-auth keypair as `(pub_b32, priv_b32)`."""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return _encode_key_b32(pub_raw), _encode_key_b32(priv_raw)


def auth_file_line(pub_b32: str) -> str:
    """Format a server-side `authorized_clients/*.auth` line."""
    _validate_b32_key(pub_b32, "public")
    return f"descriptor:x25519:{pub_b32}"


def auth_private_line(onion_addr_no_suffix: str, priv_b32: str) -> str:
    """Format a client-side `ClientOnionAuthDir/*.auth_private` line."""
    if (
        not isinstance(onion_addr_no_suffix, str)
        or _ONION_NO_SUFFIX_RE.fullmatch(onion_addr_no_suffix) is None
    ):
        raise ValueError(
            f"invalid onion address without suffix: {onion_addr_no_suffix!r}"
        )
    _validate_b32_key(priv_b32, "private")
    return f"{onion_addr_no_suffix}:descriptor:x25519:{priv_b32}"
