"""Tor v3 hidden-service descriptor decryption helpers."""

from __future__ import annotations

import base64

from stem.descriptor.hidden_service import HiddenServiceDescriptorV3


def intro_auth_keys(desc_text: str, onion_address: str) -> set[str]:
    """Decrypt a v3 hidden-service descriptor and return base64 ed25519 intro auth keys."""
    addr = onion_address.strip().lower()
    if not addr:
        raise ValueError("onion_address must be non-empty")

    desc = HiddenServiceDescriptorV3.from_str(desc_text)
    inner = desc.decrypt(addr)

    keys: set[str] = set()
    for ip in inner.introduction_points:
        if ip.auth_key_cert is None or not ip.auth_key_cert.key:
            raise ValueError("introduction point missing auth_key_cert")
        keys.add(base64.b64encode(ip.auth_key_cert.key).decode("ascii"))
    return keys
