"""Onionbalance v3 YAML configuration rendering (stdlib-only)."""

from __future__ import annotations

import json
import re

_V3_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion\Z")
_SAFE_YAML_SCALAR_RE = re.compile(r"^[A-Za-z0-9._/][A-Za-z0-9._/-]*\Z")
_YAML_RESERVED = frozenset({"true", "false", "yes", "no", "on", "off", "null", "~"})


def _yaml_scalar(value: str) -> str:
    if _SAFE_YAML_SCALAR_RE.match(value) and value.lower() not in _YAML_RESERVED:
        return value
    return json.dumps(value)


def render_ob_config(master_key_path: str, instances: list[tuple[str, str]]) -> str:
    """Render an Onionbalance v3 YAML config for a single master service.

    Matches Debian 13 onionbalance 0.2.4 schema (`services: [{key, instances: [{address, name}]}]`).
    Raises `ValueError` on an invalid key path, empty/duplicate instance name,
    or malformed v3 onion address.
    """
    if (
        not isinstance(master_key_path, str)
        or not master_key_path
        or any(ch in master_key_path for ch in ("\n", "\r", "\x00"))
    ):
        raise ValueError(f"invalid master_key_path: {master_key_path!r}")

    seen_names: set[str] = set()
    validated: list[tuple[str, str]] = []
    for name, address in instances:
        if (
            not isinstance(name, str)
            or not name
            or name != name.strip()
            or any(ch in name for ch in ("\n", "\r", "\x00"))
        ):
            raise ValueError(f"invalid instance name: {name!r}")
        if name in seen_names:
            raise ValueError(f"duplicate instance name: {name!r}")
        seen_names.add(name)

        if not isinstance(address, str) or not _V3_ONION_RE.match(address):
            raise ValueError(f"malformed v3 onion address: {address!r}")
        validated.append((name, address))

    lines = [
        "services:",
        f"  - key: {_yaml_scalar(master_key_path)}",
    ]
    if not validated:
        lines.append("    instances: []")
    else:
        lines.append("    instances:")
        for name, address in validated:
            lines.append(f"      - address: {address}")
            lines.append(f"        name: {_yaml_scalar(name)}")

    return "\n".join(lines) + "\n"
