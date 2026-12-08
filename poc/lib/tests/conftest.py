"""Shared pytest fixtures for OpenPGP signing and verification tests."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest


@dataclass(frozen=True)
class GpgKey:
    home: Path
    keyring: Path
    fpr: str


def create_gpg_key(base_dir: Path, uid: str = "PoC Test <test@invalid>") -> GpgKey:
    """Generate a throwaway ed25519 GPG key with no passphrase and export its public keyring."""
    base_dir = Path(base_dir)
    home = base_dir / "gnupg"
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)

    env = os.environ.copy()
    env["GNUPGHOME"] = str(home)

    subprocess.run(
        [
            "gpg",
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            uid,
            "ed25519",
            "default",
            "never",
        ],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )

    listed = subprocess.run(
        ["gpg", "--batch", "--with-colons", "--list-keys"],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    fpr = ""
    for line in listed.stdout.splitlines():
        fields = line.split(":")
        if fields and fields[0] == "fpr" and len(fields) > 9 and fields[9]:
            fpr = fields[9]
            break
    if not fpr:
        raise RuntimeError(f"failed to extract GPG fingerprint from:\n{listed.stdout}")

    exported = subprocess.run(
        ["gpg", "--batch", "--export"],
        env=env,
        check=True,
        capture_output=True,
    )
    keyring = base_dir / "keyring.gpg"
    keyring.write_bytes(exported.stdout)

    return GpgKey(home=home, keyring=keyring, fpr=fpr)


def sign_detached(key: GpgKey, path: Path) -> Path:
    """Create a detached binary signature `<name>.sig` next to *path*."""
    path = Path(path)
    sig_path = path.with_name(path.name + ".sig")
    env = os.environ.copy()
    env["GNUPGHOME"] = str(key.home)

    subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--detach-sign",
            "--output",
            str(sig_path),
            str(path),
        ],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return sig_path


@pytest.fixture
def gpg_key(tmp_path: Path) -> GpgKey:
    return create_gpg_key(tmp_path / "gpg_primary")


@pytest.fixture
def make_gpg_key(tmp_path: Path) -> Callable[[str], GpgKey]:
    counter = 0

    def _factory(uid: str = "PoC Other <other@invalid>") -> GpgKey:
        nonlocal counter
        counter += 1
        return create_gpg_key(tmp_path / f"gpg_extra_{counter}", uid=uid)

    return _factory


@pytest.fixture
def sign() -> Callable[[GpgKey, Path], Path]:
    return sign_detached
