from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
from collections.abc import Callable
from pathlib import Path

import pytest

from conftest import GpgKey
from pocblog.bundle import (
    BundleError,
    LeakError,
    Manifest,
    activate_due,
    current_version,
    make_bundle,
    process_inbox,
    verify_bundle,
)


def _make_sample_site(root: Path, marker: str = "hello v1") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.html").write_text(
        f"<!doctype html><html><body><p>{marker}</p></body></html>\n",
        encoding="utf-8",
    )
    posts = root / "posts" / "first"
    posts.mkdir(parents=True, exist_ok=True)
    (posts / "index.html").write_text(
        f"<!doctype html><html><body><h1>{marker}</h1></body></html>\n",
        encoding="utf-8",
    )
    return root


def _write_custom_tar(tar_path: Path, members: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with tarfile.open(tar_path, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for info, payload in members:
            if payload is None:
                tf.addfile(info)
            else:
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
    return tar_path


def _manifest_member(version: int, files: dict[str, bytes]) -> tuple[tarfile.TarInfo, bytes]:
    manifest_data = (
        json.dumps(
            {
                "version": version,
                "files": {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())},
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")
    ti = tarfile.TarInfo(name="MANIFEST.json")
    ti.type = tarfile.REGTYPE
    ti.mode = 0o644
    ti.mtime = 1700000000
    ti.uid = 0
    ti.gid = 0
    ti.uname = ""
    ti.gname = ""
    return ti, manifest_data


def test_make_bundle_is_deterministic(tmp_path: Path) -> None:
    site = _make_sample_site(tmp_path / "public", "deterministic")
    sde = 1732665600

    tar1 = make_bundle(site, version=1, out_dir=tmp_path / "out1", source_date_epoch=sde)
    # Alter filesystem mtimes on source files between runs; bundle output must stay identical.
    os.utime(site / "index.html", (sde + 1000, sde + 1000))
    os.utime(site / "posts" / "first" / "index.html", (sde + 2000, sde + 2000))
    tar2 = make_bundle(site, version=1, out_dir=tmp_path / "out2", source_date_epoch=sde)

    assert tar1.name == "bundle-1.tar"
    assert tar1.read_bytes() == tar2.read_bytes()

    with tarfile.open(tar1, mode="r:") as tf:
        members = tf.getmembers()
        names = [m.name for m in members]
        assert names == sorted(names)
        assert "MANIFEST.json" in names
        for m in members:
            assert m.mtime == sde
            assert m.uid == 0
            assert m.gid == 0
            assert m.uname == ""
            assert m.gname == ""
            if m.isdir():
                assert m.mode == 0o755
            elif m.isreg():
                assert m.mode == 0o644


def test_make_bundle_refuses_secrets(tmp_path: Path) -> None:
    site = _make_sample_site(tmp_path / "public")
    (site / "leak.txt").write_text(
        "-----BEGIN PRIVATE KEY-----\nMIIB...\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    with pytest.raises(LeakError) as exc_info:
        make_bundle(site, version=1, out_dir=out_dir, source_date_epoch=1732665600)

    assert len(exc_info.value.findings) >= 1
    assert any(f.kind == "pem-private-key" for f in exc_info.value.findings)
    assert not (out_dir / "bundle-1.tar").exists()


def test_verify_accepts_good_bundle(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    site = _make_sample_site(tmp_path / "public", "good bundle")
    tar_path = make_bundle(site, version=3, out_dir=tmp_path / "out", source_date_epoch=1732665600)
    sig_path = sign(gpg_key, tar_path)

    manifest = verify_bundle(tar_path, sig_path, gpg_key.keyring)
    assert isinstance(manifest, Manifest)
    assert manifest.version == 3
    assert set(manifest.files.keys()) == {"index.html", "posts/first/index.html"}
    assert (
        manifest.files["index.html"]
        == hashlib.sha256((site / "index.html").read_bytes()).hexdigest()
    )


def test_unsigned_bundle_rejected(tmp_path: Path, gpg_key: GpgKey) -> None:
    site = _make_sample_site(tmp_path / "public", "unsigned")
    inbox = tmp_path / "inbox"
    state_dir = tmp_path / "state"
    tar_path = make_bundle(site, version=1, out_dir=inbox, source_date_epoch=1732665600)

    with pytest.raises(BundleError):
        verify_bundle(tar_path, inbox / "bundle-1.tar.sig", gpg_key.keyring)

    staged = process_inbox(inbox, state_dir, gpg_key.keyring, now=100.0)
    assert staged == []
    assert not tar_path.exists()
    assert (state_dir / "rejected" / "bundle-1.tar").is_file()
    reason_file = state_dir / "rejected" / "bundle-1.tar.reason"
    assert reason_file.is_file()
    assert reason_file.read_text(encoding="utf-8").strip() != ""


def test_tampered_bundle_rejected(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    site = _make_sample_site(tmp_path / "public", "tamper test")
    inbox = tmp_path / "inbox"
    state_dir = tmp_path / "state"
    tar_path = make_bundle(site, version=1, out_dir=inbox, source_date_epoch=1732665600)
    sig_path = sign(gpg_key, tar_path)

    raw = bytearray(tar_path.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    tar_path.write_bytes(bytes(raw))

    with pytest.raises(BundleError):
        verify_bundle(tar_path, sig_path, gpg_key.keyring)

    staged = process_inbox(inbox, state_dir, gpg_key.keyring, now=100.0)
    assert staged == []
    assert (state_dir / "rejected" / "bundle-1.tar").is_file()
    assert (state_dir / "rejected" / "bundle-1.tar.reason").is_file()


def test_bundle_signed_by_other_key_rejected(
    tmp_path: Path,
    gpg_key: GpgKey,
    make_gpg_key: Callable[[str], GpgKey],
    sign: Callable[[GpgKey, Path], Path],
) -> None:
    other_key = make_gpg_key("Attacker <attacker@invalid>")
    site = _make_sample_site(tmp_path / "public", "other key")
    inbox = tmp_path / "inbox"
    state_dir = tmp_path / "state"
    tar_path = make_bundle(site, version=1, out_dir=inbox, source_date_epoch=1732665600)
    sig_path = sign(other_key, tar_path)

    with pytest.raises(BundleError):
        verify_bundle(tar_path, sig_path, gpg_key.keyring)

    staged = process_inbox(inbox, state_dir, gpg_key.keyring, now=100.0)
    assert staged == []
    assert (state_dir / "rejected" / "bundle-1.tar").is_file()
    assert (state_dir / "rejected" / "bundle-1.tar.reason").is_file()


def test_path_traversal_member_rejected(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    # Even when validly signed by the trusted key, unsafe tar members must be rejected.
    cases: list[tuple[str, list[tuple[tarfile.TarInfo, bytes | None]]]] = []

    # 1. Parent traversal (..)
    ti_trav = tarfile.TarInfo(name="../escape.txt")
    ti_trav.type = tarfile.REGTYPE
    cases.append(
        (
            "traversal.tar",
            [
                _manifest_member(1, {"../escape.txt": b"boom"}),
                (ti_trav, b"boom"),
            ],
        )
    )

    # 2. Absolute path
    ti_abs = tarfile.TarInfo(name="/etc/evil.txt")
    ti_abs.type = tarfile.REGTYPE
    cases.append(
        (
            "absolute.tar",
            [
                _manifest_member(1, {"/etc/evil.txt": b"boom"}),
                (ti_abs, b"boom"),
            ],
        )
    )

    # 3. Symlink member
    ti_sym = tarfile.TarInfo(name="link")
    ti_sym.type = tarfile.SYMTYPE
    ti_sym.linkname = "/etc/passwd"
    cases.append(
        (
            "symlink.tar",
            [
                _manifest_member(1, {"index.html": b"ok"}),
                (tarfile.TarInfo(name="index.html"), b"ok"),
                (ti_sym, None),
            ],
        )
    )

    # 4. FIFO / device member
    ti_fifo = tarfile.TarInfo(name="pipe")
    ti_fifo.type = tarfile.FIFOTYPE
    cases.append(
        (
            "fifo.tar",
            [
                _manifest_member(1, {"index.html": b"ok"}),
                (tarfile.TarInfo(name="index.html"), b"ok"),
                (ti_fifo, None),
            ],
        )
    )

    for filename, members in cases:
        tar_path = _write_custom_tar(tmp_path / filename, members)
        sig_path = sign(gpg_key, tar_path)
        with pytest.raises(BundleError):
            verify_bundle(tar_path, sig_path, gpg_key.keyring)


def test_truncated_bundle_rejected(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    site = _make_sample_site(tmp_path / "public", "truncated content " * 100)
    full_tar = make_bundle(site, version=1, out_dir=tmp_path / "src", source_date_epoch=1732665600)
    full_bytes = full_tar.read_bytes()

    # Case A: truncated mid-archive and then signed (passes gpgv, fails tar integrity).
    inbox_a = tmp_path / "inbox_a"
    inbox_a.mkdir()
    trunc_mid = inbox_a / "bundle-1.tar"
    trunc_mid.write_bytes(full_bytes[:700])
    sig_mid = sign(gpg_key, trunc_mid)

    with pytest.raises(BundleError):
        verify_bundle(trunc_mid, sig_mid, gpg_key.keyring)

    state_a = tmp_path / "state_a"
    assert process_inbox(inbox_a, state_a, gpg_key.keyring, now=100.0) == []
    assert (state_a / "rejected" / "bundle-1.tar").is_file()
    assert (state_a / "rejected" / "bundle-1.tar.reason").is_file()

    # Case B: truncated at trailer (after last file payload, cutting EOF zero blocks) and signed.
    with tarfile.open(full_tar, mode="r:") as tf:
        last_end = max(m.offset_data + ((m.size + 511) // 512) * 512 for m in tf.getmembers())
    trunc_eof = tmp_path / "bundle-eof.tar"
    trunc_eof.write_bytes(full_bytes[:last_end])
    sig_eof = sign(gpg_key, trunc_eof)

    with pytest.raises(BundleError):
        verify_bundle(trunc_eof, sig_eof, gpg_key.keyring)


def test_process_inbox_ignores_part_files(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    site = _make_sample_site(tmp_path / "public", "in progress")
    out = tmp_path / "out"
    tar_path = make_bundle(site, version=1, out_dir=out, source_date_epoch=1732665600)
    sig_path = sign(gpg_key, tar_path)

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    state_dir = tmp_path / "state"

    part_tar = inbox / "bundle-1.tar.part"
    part_tar.write_bytes(tar_path.read_bytes()[:200])
    (inbox / "bundle-1.tar.sig").write_bytes(sig_path.read_bytes())

    # Also test finished .tar whose .sig is still uploading as .sig.part.
    tar2 = make_bundle(site, version=2, out_dir=inbox, source_date_epoch=1732665600)
    (inbox / "bundle-2.tar.sig.part").write_bytes(b"partial-sig")

    staged = process_inbox(inbox, state_dir, gpg_key.keyring, now=100.0)
    assert staged == []
    assert part_tar.is_file()
    assert tar2.is_file()
    assert not (inbox / "rejected").exists()
    assert current_version(state_dir) == 0


def test_rollback_rejected(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    site = _make_sample_site(tmp_path / "public", "v5")
    inbox = tmp_path / "inbox"
    state_dir = tmp_path / "state"

    # Stage and activate version 5 first.
    tar5_init = make_bundle(site, version=5, out_dir=inbox, source_date_epoch=1732665600)
    sign(gpg_key, tar5_init)
    assert process_inbox(inbox, state_dir, gpg_key.keyring, now=100.0) == [5]
    assert activate_due(state_dir, now=300.0, slot_seconds=300) == 5
    assert current_version(state_dir) == 5

    # Attempt rollback with validly signed bundles 4 and 5.
    tar4 = make_bundle(site, version=4, out_dir=inbox, source_date_epoch=1732665600)
    sign(gpg_key, tar4)
    tar5 = make_bundle(site, version=5, out_dir=inbox, source_date_epoch=1732665600)
    sign(gpg_key, tar5)

    staged = process_inbox(inbox, state_dir, gpg_key.keyring, now=350.0)
    assert staged == []
    for name in ("bundle-4.tar", "bundle-5.tar"):
        assert (state_dir / "rejected" / name).is_file()
        reason = (state_dir / "rejected" / f"{name}.reason").read_text(encoding="utf-8").lower()
        assert "rollback" in reason


def test_inbox_symlink_and_version_jump_rejected(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    """Regression test for Audit H6 (inbox symlink attacks) and L5 (huge version jump)."""
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    state_dir = tmp_path / "state"
    victim_dir = tmp_path / "victim_nginx"
    victim_dir.mkdir()

    # H6 Scenario A: attacker creates inbox/rejected -> victim_dir and uploads unsigned bundle.
    os.symlink(victim_dir, inbox / "rejected")
    site = _make_sample_site(tmp_path / "public", "v1")
    make_bundle(site, version=1, out_dir=inbox, source_date_epoch=1732665600)
    assert process_inbox(inbox, state_dir, gpg_key.keyring, now=100.0) == []
    assert list(victim_dir.iterdir()) == []
    assert (state_dir / "rejected" / "bundle-1.tar.reason").is_file()

    # H6 Scenario B: attacker uploads symlinked bundle-2.tar -> /etc/hosts.
    os.symlink("/etc/hosts", inbox / "bundle-2.tar")
    assert process_inbox(inbox, state_dir, gpg_key.keyring, now=110.0) == []
    assert not (inbox / "bundle-2.tar").exists()
    assert "symlink" in (state_dir / "rejected" / "bundle-2.tar.reason").read_text(encoding="utf-8").lower()

    # L5: activate v1 then reject accidental v500 jump.
    tar1 = make_bundle(site, version=1, out_dir=inbox, source_date_epoch=1732665600)
    sign(gpg_key, tar1)
    assert process_inbox(inbox, state_dir, gpg_key.keyring, now=120.0) == [1]
    assert activate_due(state_dir, now=300.0, slot_seconds=300) == 1
    tar500 = make_bundle(site, version=500, out_dir=inbox, source_date_epoch=1732665600)
    sign(gpg_key, tar500)
    assert process_inbox(inbox, state_dir, gpg_key.keyring, now=350.0) == []
    assert "jump" in (state_dir / "rejected" / "bundle-500.tar.reason").read_text(encoding="utf-8").lower()


def test_activate_due_not_before_slot(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    site1 = _make_sample_site(tmp_path / "public1", "release one")
    inbox = tmp_path / "inbox"
    state_dir = tmp_path / "state"

    tar1 = make_bundle(site1, version=1, out_dir=inbox, source_date_epoch=1732665600)
    sign(gpg_key, tar1)
    assert process_inbox(inbox, state_dir, gpg_key.keyring, now=100.0) == [1]

    # Before first slot boundary (300): must not activate.
    assert activate_due(state_dir, now=299.0, slot_seconds=300) is None
    assert current_version(state_dir) == 0
    assert not (state_dir / "current").exists()

    # At exact slot boundary (300): activates version 1.
    assert activate_due(state_dir, now=300.0, slot_seconds=300) == 1
    assert current_version(state_dir) == 1
    assert "release one" in (state_dir / "current" / "index.html").read_text(encoding="utf-8")

    # Staged exactly on a boundary (300) becomes due only at the strictly next boundary (600).
    site2 = _make_sample_site(tmp_path / "public2", "release two")
    tar2 = make_bundle(site2, version=2, out_dir=inbox, source_date_epoch=1732665600)
    sign(gpg_key, tar2)
    assert process_inbox(inbox, state_dir, gpg_key.keyring, now=300.0) == [2]
    assert activate_due(state_dir, now=300.0, slot_seconds=300) is None
    assert activate_due(state_dir, now=599.0, slot_seconds=300) is None
    assert activate_due(state_dir, now=600.0, slot_seconds=300) == 2
    assert current_version(state_dir) == 2
    assert "release two" in (state_dir / "current" / "index.html").read_text(encoding="utf-8")


def test_activate_due_picks_highest_staged_version(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    inbox = tmp_path / "inbox"
    state_dir = tmp_path / "state"

    for ver, t in [(1, 100.0), (2, 150.0), (3, 200.0)]:
        site = _make_sample_site(tmp_path / f"pub_{ver}", f"version-{ver}")
        tar = make_bundle(site, version=ver, out_dir=inbox, source_date_epoch=1732665600)
        sign(gpg_key, tar)
        assert process_inbox(inbox, state_dir, gpg_key.keyring, now=t) == [ver]

    assert activate_due(state_dir, now=299.0, slot_seconds=300) is None
    assert activate_due(state_dir, now=300.0, slot_seconds=300) == 3
    assert current_version(state_dir) == 3
    assert "version-3" in (state_dir / "current" / "index.html").read_text(encoding="utf-8")

    # Lower versions staged in the same slot must not activate later.
    assert activate_due(state_dir, now=600.0, slot_seconds=300) is None
    assert current_version(state_dir) == 3


def test_process_inbox_quantizes_staged_at_to_slot_boundary(
    tmp_path: Path, gpg_key: GpgKey, sign: Callable[[GpgKey, Path], Path]
) -> None:
    """C9-L7: staged/<N>.json never persists exact second-level upload timestamps."""
    inbox = tmp_path / "inbox"
    state_dir = tmp_path / "state"
    site = _make_sample_site(tmp_path / "pub_q", "quantized")
    tar = make_bundle(site, version=1, out_dir=inbox, source_date_epoch=1732665600)
    sign(gpg_key, tar)

    assert process_inbox(inbox, state_dir, gpg_key.keyring, now=1732700123.75, slot_seconds=86400) == [1]
    staged_meta_path = state_dir / "staged" / "1.json"
    meta = json.loads(staged_meta_path.read_text(encoding="utf-8"))
    assert meta["staged_at"] == 1732665600.0
    assert int(meta["staged_at"]) % 86400 == 0
    assert meta["staged_slot"] == 20054
    # C12-I5: persistent filesystem mtime is quantized to slot boundary as well
    assert int(staged_meta_path.stat().st_mtime) == 1732665600
    assert int((state_dir / "releases" / "1").stat().st_mtime) == 1732665600
    assert activate_due(state_dir, now=1732751999.0, slot_seconds=86400) is None
    assert activate_due(state_dir, now=1732752000.0, slot_seconds=86400) == 1
