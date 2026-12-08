#!/usr/bin/env python3
"""Host-side publishing runbook: build -> sign -> atomic SFTP upload to all fronts."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import COMPOSE_FILE, FRONTS, dexec  # noqa: E402

_SFTP_UPLOAD_SCRIPT = r"""
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

version = int(sys.argv[1])
fronts = sys.argv[2:]

run_dir = Path("/run/op-admin")
stage = Path(tempfile.mkdtemp(prefix=f"publish-v{version}-", dir=str(run_dir)))
try:
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tf:
        tf.extractall(path=stage, filter="data")

    tar_file = stage / f"bundle-{version}.tar"
    sig_file = stage / f"bundle-{version}.tar.sig"
    if not tar_file.is_file() or not sig_file.is_file():
        raise RuntimeError(f"missing expected bundle files in tar stream: {list(stage.iterdir())}")

    # Upload signature first (as .part then rename), then bundle tar (as .part then rename)
    # so process_inbox never sees bundle-N.tar without its matching .sig.
    batch = (
        f"put {sig_file} upload/bundle-{version}.tar.sig.part\n"
        f"rename upload/bundle-{version}.tar.sig.part upload/bundle-{version}.tar.sig\n"
        f"put {tar_file} upload/bundle-{version}.tar.part\n"
        f"rename upload/bundle-{version}.tar.part upload/bundle-{version}.tar\n"
    ).encode("utf-8")

    for front in fronts:
        last_err = ""
        ok = False
        for attempt in range(1, 4):
            proc = subprocess.run(
                [
                    "sftp",
                    "-F",
                    "/home/op/ssh/config",
                    "-o",
                    "BatchMode=yes",
                    "-b",
                    "-",
                    f"inbox@{front}",
                ],
                input=batch,
                capture_output=True,
                timeout=90,
            )
            if proc.returncode == 0:
                ok = True
                break
            last_err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
            if attempt < 3:
                time.sleep(5)
        if not ok:
            raise RuntimeError(f"sftp upload to {front} failed after 3 attempts: {last_err}")
finally:
    shutil.rmtree(stage, ignore_errors=True)
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build, sign, and upload a site bundle to all fronts.")
    parser.add_argument("--version", type=int, required=True, help="Monotonically increasing positive bundle version.")
    parser.add_argument(
        "--sde",
        type=int,
        default=None,
        help="SOURCE_DATE_EPOCH Unix timestamp (default: 00:00 UTC today).",
    )
    args = parser.parse_args(argv)

    if args.version <= 0:
        print(f"invalid --version: {args.version} (must be > 0)", file=sys.stderr)
        return 1

    sde = args.sde if args.sde is not None else (int(time.time()) // 86400) * 86400

    # 1. Build site in op-build (preserving exit code 2 on leak/secret refusal).
    build_proc = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "op-build",
            "python3",
            "/opt/op/publish.py",
            "--src",
            "/work/site",
            "--out",
            "/work/public",
            "--sde",
            str(sde),
            "--tar-stdout",
        ],
        capture_output=True,
        check=False,
        timeout=180,
    )
    if build_proc.returncode != 0:
        if build_proc.stderr:
            sys.stderr.buffer.write(build_proc.stderr)
            sys.stderr.buffer.flush()
        return build_proc.returncode

    public_tar = build_proc.stdout

    # 2. Sign posts and bundle inside op-sign.
    signed_tar = dexec(
        "op-sign",
        [
            "python3",
            "/opt/op/sign.py",
            "sign-bundle",
            "--stdin-tar",
            "--version",
            str(args.version),
            "--sde",
            str(sde),
            "--out-tar-stdout",
        ],
        input=public_tar,
        timeout=180,
    )

    # 3. Upload bundle + signature via SFTP from op-admin to each front's inbox.
    dexec(
        "op-admin",
        ["python3", "-c", _SFTP_UPLOAD_SCRIPT, str(args.version), *FRONTS],
        input=signed_tar,
        timeout=300,
    )

    print(f"published bundle-{args.version}.tar to {', '.join(FRONTS)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
