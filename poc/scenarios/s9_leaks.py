#!/usr/bin/env python3
"""Scenario 9: Static-site leak checks, deterministic mtimes, and secret refusal."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import COMPOSE_FILE, RUNBOOKS_DIR, dexec, scenario  # noqa: E402

FIXED_SDE = 1767225600  # 2026-01-01T00:00:00Z

_CLEAN_BUILD_AND_CHECK_SCRIPT = r"""
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from pocblog.bundle import make_bundle
from pocblog.leakcheck import find_secrets, find_site_leaks

sde = int(sys.argv[1])
tmp = Path(tempfile.mkdtemp(prefix="s9-clean-"))
try:
    out_dir = tmp / "public"
    res = subprocess.run(
        [
            "python3",
            "/opt/op/publish.py",
            "--src",
            "/work/site",
            "--out",
            str(out_dir),
            "--sde",
            str(sde),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"clean publish.py failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()}"
        )

    site_leaks = find_site_leaks(out_dir)
    secret_findings = find_secrets(out_dir)

    bundle_dir = tmp / "bundles"
    tar_path = make_bundle(out_dir, 999, bundle_dir, sde)

    mismatched_mtimes = []
    member_count = 0
    with tarfile.open(tar_path, mode="r:") as tf:
        for member in tf.getmembers():
            member_count += 1
            if member.mtime != sde:
                mismatched_mtimes.append({"name": member.name, "mtime": member.mtime})

    print(
        json.dumps(
            {
                "sde": sde,
                "site_leaks": [
                    {"path": f.path, "kind": f.kind, "detail": f.detail} for f in site_leaks
                ],
                "secret_findings": [
                    {"path": f.path, "kind": f.kind, "detail": f.detail} for f in secret_findings
                ],
                "bundle_members": member_count,
                "mismatched_mtimes": mismatched_mtimes,
            }
        )
    )
finally:
    shutil.rmtree(tmp, ignore_errors=True)
"""

_REFUSAL_CHECK_SCRIPT = r"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sde = int(sys.argv[1])
tmp = Path(tempfile.mkdtemp(prefix="s9-refuse-"))
try:
    out_dir = tmp / "public"
    res = subprocess.run(
        [
            "python3",
            "/opt/op/publish.py",
            "--src",
            "/work/site",
            "--out",
            str(out_dir),
            "--sde",
            str(sde),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    print(
        json.dumps(
            {
                "returncode": res.returncode,
                "out_exists": out_dir.exists(),
                "stderr": res.stderr.strip(),
                "stdout": res.stdout.strip(),
            }
        )
    )
finally:
    shutil.rmtree(tmp, ignore_errors=True)
"""


def _run_op_build_refusal(sde: int) -> dict:
    raw = dexec("op-build", ["python3", "-c", _REFUSAL_CHECK_SCRIPT, str(sde)], timeout=150)
    return json.loads(raw.decode("utf-8"))


def _run_host_publish_refusal(sde: int) -> dict:
    proc = subprocess.run(
        [
            sys.executable,
            str(RUNBOOKS_DIR / "publish.py"),
            "--version",
            "9999",
            "--sde",
            str(sde),
        ],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    return {
        "returncode": proc.returncode,
        "stderr": proc.stderr.strip(),
        "stdout": proc.stdout.strip(),
    }


def main() -> None:
    with scenario("s9_leaks") as data:
        # 1. Clean build: zero site leaks, zero secret findings, and all tar mtimes == FIXED_SDE.
        clean_raw = dexec(
            "op-build",
            ["python3", "-c", _CLEAN_BUILD_AND_CHECK_SCRIPT, str(FIXED_SDE)],
            timeout=150,
        )
        clean = json.loads(clean_raw.decode("utf-8"))
        data["clean_build"] = clean

        assert clean["site_leaks"] == [], f"unexpected site leaks: {clean['site_leaks']}"
        assert clean["secret_findings"] == [], f"unexpected secret findings: {clean['secret_findings']}"
        assert clean["bundle_members"] > 0, "test bundle had zero tar members"
        assert clean["mismatched_mtimes"] == [], (
            f"bundle tar mtimes did not match SDE {FIXED_SDE}: {clean['mismatched_mtimes']}"
        )

        # 2. Plant hs_ed25519_secret_key under /work/site/static/backup/ -> must exit 2, no output.
        dexec(
            "op-build",
            [
                "python3",
                "-c",
                (
                    "from pathlib import Path; "
                    "p = Path('/work/site/static/backup/hs_ed25519_secret_key'); "
                    "p.parent.mkdir(parents=True, exist_ok=True); "
                    "p.write_bytes(b'== ed25519v1-secret: type0 ==\\x00\\x00\\x00' + b'A' * 64)"
                ),
            ],
            timeout=30,
        )
        try:
            key_build_res = _run_op_build_refusal(FIXED_SDE)
            key_host_res = _run_host_publish_refusal(FIXED_SDE)
            data["planted_hs_secret_key"] = {
                "op_build": key_build_res,
                "host_publish": key_host_res,
            }
            assert key_build_res["returncode"] == 2, (
                f"expected exit 2 for planted hs_ed25519_secret_key, got {key_build_res}"
            )
            assert not key_build_res["out_exists"], (
                "output directory was unexpectedly created for planted hs_ed25519_secret_key"
            )
            assert key_host_res["returncode"] == 2, (
                f"expected host publish.py exit 2 for planted hs_ed25519_secret_key, got {key_host_res}"
            )
        finally:
            dexec(
                "op-build",
                [
                    "sh",
                    "-c",
                    "rm -f /work/site/static/backup/hs_ed25519_secret_key && rmdir /work/site/static/backup 2>/dev/null || true",
                ],
                timeout=30,
            )

        # 3. Plant PEM private key block in a temporary post -> must exit 2, no output.
        pem_post = (
            "---\n"
            'title: "Leaked Test Post"\n'
            "date: 2026-01-01T00:00:00Z\n"
            "---\n\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA0testkeymaterial\n"
            "-----END PRIVATE KEY-----\n"
        )
        dexec(
            "op-build",
            [
                "python3",
                "-c",
                "import sys; from pathlib import Path; "
                "Path('/work/site/content/posts/leaked-test.md').write_text(sys.stdin.read(), encoding='utf-8')",
            ],
            input=pem_post.encode("utf-8"),
            timeout=30,
        )
        try:
            pem_build_res = _run_op_build_refusal(FIXED_SDE)
            pem_host_res = _run_host_publish_refusal(FIXED_SDE)
            data["planted_pem_post"] = {
                "op_build": pem_build_res,
                "host_publish": pem_host_res,
            }
            assert pem_build_res["returncode"] == 2, (
                f"expected exit 2 for planted PEM post, got {pem_build_res}"
            )
            assert not pem_build_res["out_exists"], (
                "output directory was unexpectedly created for planted PEM post"
            )
            assert pem_host_res["returncode"] == 2, (
                f"expected host publish.py exit 2 for planted PEM post, got {pem_host_res}"
            )
        finally:
            dexec(
                "op-build",
                ["rm", "-f", "/work/site/content/posts/leaked-test.md"],
                timeout=30,
            )


if __name__ == "__main__":
    main()
