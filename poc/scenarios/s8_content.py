#!/usr/bin/env python3
"""Scenario 8: Slot-based content publishing, rejected uploads, and front containment."""

from __future__ import annotations

import json
import math
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from endgame_cookie import fetch_past_captcha  # noqa: E402
from harness import (  # noqa: E402
    FRONTS,
    RUNBOOKS_DIR,
    dexec,
    front_addrs,
    front_status,
    scenario,
    wait_next_slot,
    wait_until,
)
from pocblog.thresholds import SLOT_SECONDS_POC  # noqa: E402

_UPDATE_MARKER_SCRIPT = r"""
import re
import sys
from pathlib import Path

marker = sys.argv[1]
post = Path("/work/site/content/posts/first-post.md")
text = post.read_text(encoding="utf-8")
lines = [line for line in text.splitlines() if not re.match(r"^POC_VERSION_MARKER_\d+$", line.strip())]
while lines and not lines[-1].strip():
    lines.pop()
lines.append("")
lines.append(marker)
post.write_text("\n".join(lines) + "\n", encoding="utf-8")
"""

_BUILD_BAD_BUNDLES_SCRIPT = r"""
import io
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, "/opt/op")
import sign as op_sign
from pocblog.bundle import make_bundle

v_unsigned = int(sys.argv[1])
v_tampered = int(sys.argv[2])
v_rollback = int(sys.argv[3])
v_untrusted = int(sys.argv[4])
sde = int(sys.argv[5])

tmp = Path(tempfile.mkdtemp(prefix="s8-bad-"))
try:
    pub = tmp / "public"
    pub.mkdir()
    (pub / "index.html").write_text(
        "<!doctype html><html><body><p>bad bundle test</p></body></html>\n",
        encoding="utf-8",
    )

    out_files = []

    # 1. Unsigned bundle (no .sig).
    d_unsigned = tmp / "unsigned"
    tar_unsigned = make_bundle(pub, v_unsigned, d_unsigned, sde)
    out_files.append(tar_unsigned)

    # 2. One-byte-tampered bundle (valid signature, then 1 byte flipped in .tar).
    d_tampered = tmp / "tampered"
    tar_tampered, sig_tampered = op_sign.bundle_and_sign(pub, v_tampered, d_tampered, sde)
    raw = bytearray(tar_tampered.read_bytes())
    raw[0] ^= 0x01
    tar_tampered.write_bytes(bytes(raw))
    out_files.extend([sig_tampered, tar_tampered])

    # 3. Rollback bundle (valid signature for version <= current).
    d_rollback = tmp / "rollback"
    tar_rollback, sig_rollback = op_sign.bundle_and_sign(pub, v_rollback, d_rollback, sde)
    out_files.extend([sig_rollback, tar_rollback])

    # 4. Bundle signed by a freshly generated untrusted GPG key.
    d_untrusted = tmp / "untrusted"
    untrusted_gpg = tmp / "untrusted-gpg"
    op_sign.ensure_key(uid="Untrusted PoC <untrusted@invalid>", gnupghome=untrusted_gpg)
    tar_untrusted, sig_untrusted = op_sign.bundle_and_sign(
        pub, v_untrusted, d_untrusted, sde, gnupghome=untrusted_gpg
    )
    out_files.extend([sig_untrusted, tar_untrusted])

    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.GNU_FORMAT) as tf:
        for path in out_files:
            payload = path.read_bytes()
            info = tarfile.TarInfo(name=path.name)
            info.type = tarfile.REGTYPE
            info.mode = 0o644
            info.size = len(payload)
            info.mtime = sde
            info.uid = 0
            info.gid = 0
            tf.addfile(info, io.BytesIO(payload))
    sys.stdout.buffer.flush()
finally:
    shutil.rmtree(tmp, ignore_errors=True)
"""

_UPLOAD_BAD_BUNDLES_SCRIPT = r"""
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

versions = [int(v) for v in sys.argv[1:]]
run_dir = Path("/run/op-admin")
stage = Path(tempfile.mkdtemp(prefix="s8-bad-upload-", dir=str(run_dir)))
try:
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tf:
        tf.extractall(path=stage)

    batch_lines = []
    for ver in versions:
        sig = stage / f"bundle-{ver}.tar.sig"
        tar = stage / f"bundle-{ver}.tar"
        if sig.is_file():
            batch_lines.append(f"put {sig} upload/{sig.name}.part")
            batch_lines.append(f"rename upload/{sig.name}.part upload/{sig.name}")
        if not tar.is_file():
            raise RuntimeError(f"missing expected {tar.name} in staged bad bundles")
        batch_lines.append(f"put {tar} upload/{tar.name}.part")
        batch_lines.append(f"rename upload/{tar.name}.part upload/{tar.name}")

    batch = ("\n".join(batch_lines) + "\n").encode("utf-8")
    last_err = ""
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
                "inbox@front1",
            ],
            input=batch,
            capture_output=True,
            timeout=90,
        )
        if proc.returncode == 0:
            sys.exit(0)
        last_err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
        if attempt < 3:
            time.sleep(5)
    raise RuntimeError(f"sftp bad-bundle upload to front1 failed: {last_err}")
finally:
    shutil.rmtree(stage, ignore_errors=True)
"""

_FRONT1_LEAKCHECK_SCRIPT = r"""
import json
from pathlib import Path
from pocblog.leakcheck import find_secrets

ALLOWED_PREFIXES = ("tor-admin/", "admin-onion/")
findings = find_secrets(Path("/var/lib/poc"))
allowed = []
unexpected = []
for f in findings:
    item = {"path": f.path, "kind": f.kind, "detail": f.detail}
    if any(f.path == p.rstrip("/") or f.path.startswith(p) for p in ALLOWED_PREFIXES):
        allowed.append(item)
    else:
        unexpected.append(item)

print(json.dumps({"allowed_count": len(allowed), "unexpected": unexpected}))
"""

_FRONT1_CONNECT_FRONT2_SCRIPT = r"""
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from stem.control import Controller

target = sys.argv[1].strip().lower()
tmp = Path(tempfile.mkdtemp(prefix="s8-tor-probe-"))
proc = None
try:
    torrc = tmp / "torrc"
    torrc.write_text(
        "%include /etc/poc/tornet/client.conf\n"
        f"DataDirectory {tmp / 'data'}\n"
        "SocksPort 127.0.0.1:19050\n"
        "ControlPort 127.0.0.1:19051\n"
        "CookieAuthentication 1\n"
        f"Log notice file {tmp / 'tor.log'}\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        ["tor", "-f", str(torrc)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    bootstrapped = False
    t0 = time.monotonic()
    while time.monotonic() - t0 < 45:
        try:
            with Controller.from_port("127.0.0.1", 19051) as ctrl:
                ctrl.authenticate()
                if "PROGRESS=100" in ctrl.get_info("status/bootstrap-phase"):
                    bootstrapped = True
                    break
        except Exception:
            pass
        time.sleep(1)

    if not bootstrapped:
        raise RuntimeError("temporary loopback Tor probe on front1 failed to bootstrap")

    res = subprocess.run(
        ["nc", "-w", "15", "-z", "-X", "5", "-x", "127.0.0.1:19050", target, "22"],
        capture_output=True,
        text=True,
        timeout=25,
    )
    print(
        json.dumps(
            {
                "bootstrapped": True,
                "target": target,
                "returncode": res.returncode,
                "stderr": res.stderr.strip(),
            }
        )
    )
finally:
    if proc is not None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    shutil.rmtree(tmp, ignore_errors=True)
"""


def _read_front_versions() -> dict[str, int]:
    return {f: int(front_status(f)["bundle_version"]) for f in FRONTS}


def main() -> None:
    with scenario("s8_content") as data:
        # 1. Read current bundle version N across all 4 fronts.
        initial_versions = _read_front_versions()
        unique_versions = set(initial_versions.values())
        assert len(unique_versions) == 1, (
            f"fronts disagree on initial bundle_version: {initial_versions}"
        )
        old_ver = next(iter(unique_versions))
        new_ver = old_ver + 1
        marker = f"POC_VERSION_MARKER_{new_ver}"

        data["old_version"] = old_ver
        data["new_version"] = new_ver
        data["marker"] = marker

        # Ensure ample time before the next 300s slot boundary so publish + pre-slot checks
        # reliably complete inside the same slot before activation.
        now = time.time()
        rem_in_slot = SLOT_SECONDS_POC - (now % SLOT_SECONDS_POC)
        if rem_in_slot < 110:
            time.sleep(rem_in_slot + 3.0)

        slot_start_epoch = math.floor(time.time() / SLOT_SECONDS_POC) * SLOT_SECONDS_POC
        next_slot_epoch = slot_start_epoch + SLOT_SECONDS_POC

        # 2. Update first-post.md with the new version marker and publish N+1.
        dexec("op-build", ["python3", "-c", _UPDATE_MARKER_SCRIPT, marker], timeout=30)

        pub = subprocess.run(
            [sys.executable, str(RUNBOOKS_DIR / "publish.py"), "--version", str(new_ver)],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        assert pub.returncode == 0, (
            f"publish.py --version {new_ver} failed (rc={pub.returncode}): "
            f"{(pub.stderr or pub.stdout).strip()}"
        )

        # Wait for all 4 fronts to stage bundle-(N+1) before verifying pre-slot isolation.
        def all_staged() -> bool:
            for f in FRONTS:
                chk = subprocess.run(
                    [
                        "docker",
                        "compose",
                        "-f",
                        str(RUNBOOKS_DIR.parent / "compose.yaml"),
                        "exec",
                        "-T",
                        f,
                        "test",
                        "-f",
                        f"/var/lib/poc/site/staged/{new_ver}.json",
                    ],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                if chk.returncode != 0:
                    return False
            return True

        assert wait_until(all_staged, timeout_s=45, interval_s=2), (
            f"bundle {new_ver} was not staged on all 4 fronts within 45s"
        )

        # 3. Before the next slot boundary: verify no front serves the new marker yet.
        addrs = front_addrs()
        assert set(addrs.keys()) == set(FRONTS), f"not all fronts running: {addrs}"

        pre_slot_versions = _read_front_versions()
        pre_slot_has_marker: dict[str, bool] = {}
        for f in FRONTS:
            assert time.time() < next_slot_epoch, (
                "slot boundary elapsed before pre-slot checks completed"
            )
            assert pre_slot_versions[f] == old_ver, (
                f"{f} activated version {pre_slot_versions[f]} before slot boundary (expected {old_ver})"
            )
            body = fetch_past_captcha(addrs[f], "/posts/first-post/", via="reader")
            assert b"First Placeholder Post" in body, (
                f"{f} pre-slot post body missing expected content"
            )
            has_marker = marker.encode("utf-8") in body
            pre_slot_has_marker[f] = has_marker
            assert not has_marker, f"{f} already served {marker} before slot boundary"

        data["pre_slot"] = {
            "versions": pre_slot_versions,
            "has_marker": pre_slot_has_marker,
        }

        # 4. Wait until the next slot boundary + 30s, then verify all 4 fronts serve N+1 + marker.
        wait_next_slot(slot_seconds=SLOT_SECONDS_POC, buffer_s=30)

        assert wait_until(
            lambda: all(v == new_ver for v in _read_front_versions().values()),
            timeout_s=30,
            interval_s=3,
        ), f"not all fronts activated version {new_ver}: {_read_front_versions()}"

        post_slot_versions = _read_front_versions()
        post_slot_has_marker: dict[str, bool] = {}
        for f in FRONTS:
            assert post_slot_versions[f] == new_ver, (
                f"{f} bundle_version={post_slot_versions[f]} after slot (expected {new_ver})"
            )
            body = fetch_past_captcha(addrs[f], "/posts/first-post/", via="reader")
            has_marker = marker.encode("utf-8") in body
            post_slot_has_marker[f] = has_marker
            assert has_marker, f"{f} did not serve {marker} after slot boundary"

        data["post_slot"] = {
            "versions": post_slot_versions,
            "has_marker": post_slot_has_marker,
        }

        # 5. Test all 4 rejected upload cases on front1.
        v_unsigned = new_ver + 10
        v_tampered = new_ver + 11
        v_rollback = old_ver
        v_untrusted = new_ver + 12
        cases = {
            "unsigned": v_unsigned,
            "tampered": v_tampered,
            "rollback": v_rollback,
            "untrusted_key": v_untrusted,
        }
        sde = (int(time.time()) // 86400) * 86400

        bad_tar = dexec(
            "op-sign",
            [
                "python3",
                "-c",
                _BUILD_BAD_BUNDLES_SCRIPT,
                str(v_unsigned),
                str(v_tampered),
                str(v_rollback),
                str(v_untrusted),
                str(sde),
            ],
            timeout=120,
        )

        try:
            dexec(
                "op-admin",
                [
                    "python3",
                    "-c",
                    _UPLOAD_BAD_BUNDLES_SCRIPT,
                    str(v_unsigned),
                    str(v_tampered),
                    str(v_rollback),
                    str(v_untrusted),
                ],
                input=bad_tar,
                timeout=150,
            )

            def all_rejected() -> bool:
                check_cmd = " && ".join(
                    f"test -s /var/lib/poc/site/rejected/bundle-{ver}.tar.reason"
                    for ver in cases.values()
                )
                proc = subprocess.run(
                    [
                        "docker",
                        "compose",
                        "-f",
                        str(RUNBOOKS_DIR.parent / "compose.yaml"),
                        "exec",
                        "-T",
                        "front1",
                        "sh",
                        "-c",
                        check_cmd,
                    ],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                return proc.returncode == 0

            assert wait_until(all_rejected, timeout_s=45, interval_s=2), (
                "not all 4 invalid uploads were rejected with .reason files on front1 within 45s"
            )

            reasons: dict[str, str] = {}
            for label, ver in cases.items():
                raw_reason = dexec(
                    "front1",
                    ["cat", f"/var/lib/poc/site/rejected/bundle-{ver}.tar.reason"],
                    timeout=15,
                )
                reason_text = raw_reason.decode("utf-8", errors="replace").strip()
                reasons[label] = reason_text
                assert reason_text, f"empty rejection reason for {label} (bundle-{ver}.tar)"

            data["rejected_uploads"] = {
                label: {"version": cases[label], "reason": reasons[label]} for label in cases
            }

            assert (
                "unsigned" in reasons["unsigned"].lower()
                or "signature" in reasons["unsigned"].lower()
            ), f"unexpected unsigned rejection reason: {reasons['unsigned']!r}"
            assert "signature" in reasons["tampered"].lower(), (
                f"unexpected tampered rejection reason: {reasons['tampered']!r}"
            )
            assert "rollback" in reasons["rollback"].lower(), (
                f"unexpected rollback rejection reason: {reasons['rollback']!r}"
            )
            assert "signature" in reasons["untrusted_key"].lower(), (
                f"unexpected untrusted_key rejection reason: {reasons['untrusted_key']!r}"
            )

            after_bad_ver = int(front_status("front1")["bundle_version"])
            assert after_bad_ver == new_ver, (
                f"front1 bundle_version changed to {after_bad_ver} after rejected uploads"
            )
        finally:
            rm_paths = " ".join(
                f"/var/lib/poc/site/rejected/bundle-{ver}.tar "
                f"/var/lib/poc/site/rejected/bundle-{ver}.tar.sig "
                f"/var/lib/poc/site/rejected/bundle-{ver}.tar.reason"
                for ver in cases.values()
            )
            dexec("front1", ["sh", "-c", f"rm -f {rm_paths}"], timeout=30)

        # 6. Compromise containment checks on front1.
        leak_raw = dexec("front1", ["python3", "-c", _FRONT1_LEAKCHECK_SCRIPT], timeout=30)
        leak_res = json.loads(leak_raw.decode("utf-8"))
        assert leak_res["unexpected"] == [], (
            f"unexpected secret findings in front1:/var/lib/poc: {leak_res['unexpected']}"
        )

        find_raw = dexec(
            "front1",
            [
                "find",
                "/var/lib/poc",
                "/home",
                "(",
                "-name",
                "*_admin",
                "-o",
                "-name",
                "*.auth_private",
                ")",
            ],
            timeout=30,
        )
        found_keys = [line for line in find_raw.decode("utf-8").splitlines() if line.strip()]
        assert found_keys == [], f"unexpected admin/auth_private files on front1: {found_keys}"

        # Attempt connection from front1 to front2's admin onion (must fail).
        inv = json.loads(dexec("op-admin", ["cat", "/home/op/inventory.json"], timeout=20).decode("utf-8"))
        front2_admin = inv["front2"]["admin_onion"]
        probe_raw = dexec(
            "front1",
            ["python3", "-c", _FRONT1_CONNECT_FRONT2_SCRIPT, front2_admin],
            timeout=90,
        )
        probe_res = json.loads(probe_raw.decode("utf-8"))
        assert probe_res["bootstrapped"] is True, "front1 Tor probe did not bootstrap"
        assert probe_res["returncode"] != 0, (
            f"front1 unexpectedly connected to front2 admin onion {front2_admin}: {probe_res}"
        )

        data["containment"] = {
            "front1_allowed_secret_findings": leak_res["allowed_count"],
            "front1_unexpected_secret_findings": leak_res["unexpected"],
            "front1_admin_or_auth_files": found_keys,
            "front1_to_front2_admin_probe": probe_res,
        }


if __name__ == "__main__":
    main()
