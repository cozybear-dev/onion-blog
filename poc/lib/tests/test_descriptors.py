"""Tests for pocblog.descriptors."""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from stem.descriptor.hidden_service import (
    HiddenServiceDescriptorV3,
    InnerLayer,
    IntroductionPointV3,
)

from pocblog.descriptors import intro_auth_keys


def _make_descriptor(num_points: int = 3) -> tuple[str, str, set[str]]:
    key = Ed25519PrivateKey.generate()
    pub_bytes = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    address = HiddenServiceDescriptorV3.address_from_identity_key(pub_bytes)
    ips = [
        IntroductionPointV3.create_for_address(f"192.0.2.{i + 1}", 9001)
        for i in range(num_points)
    ]
    expected = {base64.b64encode(ip.auth_key_cert.key).decode("ascii") for ip in ips}
    inner = InnerLayer.create(introduction_points=ips)
    desc = HiddenServiceDescriptorV3.create(identity_key=key, inner_layer=inner)
    return str(desc), address, expected


def test_intro_auth_keys_from_created_descriptor() -> None:
    desc_text, address, expected = _make_descriptor(num_points=3)

    keys = intro_auth_keys(desc_text, address)
    assert len(keys) == 3
    assert keys == expected

    # Also works without the .onion suffix
    keys_no_suffix = intro_auth_keys(desc_text, address.removesuffix(".onion"))
    assert keys_no_suffix == expected


def test_intro_auth_keys_wrong_address_raises() -> None:
    desc_text, _address, _expected = _make_descriptor(num_points=3)
    other_key = Ed25519PrivateKey.generate()
    other_pub = other_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    other_addr = HiddenServiceDescriptorV3.address_from_identity_key(other_pub)

    with pytest.raises(ValueError):
        intro_auth_keys(desc_text, other_addr)
