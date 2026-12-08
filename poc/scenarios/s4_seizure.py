#!/usr/bin/env python3
"""Scenario 4: Front seizure (availability during outage + disk/runtime secret audit)."""

from __future__ import annotations

import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import (  # noqa: E402
    COMPOSE_FILE,
    RESULTS_DIR,
    RUNBOOKS_DIR,
    Summary,
    compose,
    dexec,
    front_own_intro_points,
    front_status,
    master_addr,
    master_intro_points,
    measure,
    op_ssh,
    scenario,
    sh,
    wait_until,
)
from pocblog.leakcheck import find_secrets  # noqa: E402
from pocblog.stats import flood_passes  # noqa: E402

TARGET_FRONT = "front3"
TARGET_VOLUME = "poc_front3-persist"
SEIZURE_MEASURE_WINDOW_S = 300.0
ALLOWED_SECRET_PREFIXES: tuple[str, ...] = (
    "var/lib/poc/tor-admin/",
    "var/lib/poc/admin-onion/",
)


def _load_baseline() -> Summary:
    baseline_path = RESULTS_DIR / "s1_baseline.json"
    if not baseline_path.is_file():
        raise RuntimeError(f"missing baseline results file: {baseline_path}")
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    summary_dict = payload.get("data", {}).get("summary")
    if not isinstance(summary_dict, dict):
        raise RuntimeError(f"missing data.summary in {baseline_path}")
    return Summary.from_dict(summary_dict)


def _parse_endgame_secrets(raw: bytes) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        parsed[k.strip()] = v.strip()
    return parsed


def _pem_body_bytes(pem_bytes: bytes) -> bytes:
    lines = [
        line.strip()
        for line in pem_bytes.splitlines()
        if line.strip() and not line.strip().startswith(b"-----")
    ]
    return b"".join(lines)


def _container_id(service: str) -> str:
    cid = compose("ps", "-a", "-q", service, timeout=20).decode("utf-8").strip()
    if not cid:
        raise RuntimeError(f"could not resolve container id for service {service!r}")
    return cid.splitlines()[0].strip()


def _docker_cp_single_file(cid: str, container_path: str) -> tuple[bool, bytes | None]:
    """Stream `docker cp <cid>:<path> -` and return (is_regular_file, bytes_or_None).

    Skips directories, sockets, FIFOs, and symlinks without copying unmodified
    base-image directory trees.
    """
    proc = subprocess.Popen(
        ["docker", "cp", f"{cid}:{container_path}", "-"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None
    try:
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|*") as tf:
                member = tf.next()
                if member is None or not member.isfile():
                    return False, None
                fh = tf.extractfile(member)
                if fh is None:
                    return False, None
                content = fh.read()
                return True, content
        except (tarfile.TarError, EOFError, OSError):
            return False, None
    finally:
        try:
            proc.stdout.close()
        except OSError:
            pass
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except OSError:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def _write_extracted_file(root: Path, rel_posix: str, content: bytes) -> Path:
    dest = root / rel_posix.lstrip("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(content)
    dest.chmod(0o600)
    return dest


def _extract_docker_diff(cid: str, dest_root: Path) -> dict[str, Any]:
    raw_diff = sh("docker", "diff", cid, timeout=60).decode("utf-8", errors="replace")
    entries: list[tuple[str, str]] = []
    for line in raw_diff.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        entries.append((parts[0], parts[1]))

    ac_paths = [path for kind, path in entries if kind in {"A", "C"}]
    ac_set = set(ac_paths)

    # Any path that is a strict directory prefix of another diff entry is a directory.
    dir_prefixes: set[str] = set()
    for path in ac_set:
        cur = path
        while True:
            parent = cur.rsplit("/", 1)[0] if "/" in cur else ""
            if not parent or parent == cur:
                break
            dir_prefixes.add(parent)
            cur = parent

    extracted_files: list[str] = []
    var_log_files: dict[str, bytes] = {}
    skipped_dirs_or_special = 0

    for path in sorted(ac_set):
        rel = path.lstrip("/")
        if not rel or rel == "var/lib/poc" or rel.startswith("var/lib/poc/"):
            skipped_dirs_or_special += 1
            continue
        if path in dir_prefixes:
            skipped_dirs_or_special += 1
            continue

        is_file, content = _docker_cp_single_file(cid, path)
        if not is_file or content is None:
            skipped_dirs_or_special += 1
            continue

        _write_extracted_file(dest_root, rel, content)
        extracted_files.append(rel)
        if rel.startswith("var/log/"):
            var_log_files[rel] = content

    return {
        "total_diff_entries": len(entries),
        "ac_entries": len(ac_paths),
        "extracted_files": extracted_files,
        "skipped_dirs_or_special": skipped_dirs_or_special,
        "var_log_files": var_log_files,
    }


def _extract_persist_volume(volume_name: str, dest_root: Path) -> list[str]:
    tar_bytes = sh(
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--pull=never",
        "-v",
        f"{volume_name}:/var/lib/poc:ro",
        "poc-base",
        "tar",
        "-C",
        "/var/lib/poc",
        "-cf",
        "-",
        ".",
        timeout=90,
    )
    extracted: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            clean = member.name.lstrip("./")
            if not clean:
                continue
            rel = f"var/lib/poc/{clean}"
            if member.isdir():
                (dest_root / rel).mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                fh = tf.extractfile(member)
                if fh is not None:
                    _write_extracted_file(dest_root, rel, fh.read())
                    extracted.append(rel)
    return sorted(extracted)


def _check_var_log_against_fresh_image(var_log_files: dict[str, bytes]) -> tuple[list[str], str]:
    """Compare non-empty /var/log files from docker diff against a fresh never-started poc-front."""
    fresh_cid = sh("docker", "create", "--pull=never", "poc-front", timeout=30).decode("utf-8").strip()
    violations: list[str] = []
    try:
        for rel, content in sorted(var_log_files.items()):
            if len(content) == 0:
                continue
            is_file, fresh_content = _docker_cp_single_file(fresh_cid, "/" + rel)
            if not is_file or fresh_content is None:
                violations.append(f"{rel}: not present in fresh poc-front image ({len(content)} bytes)")
            elif fresh_content != content:
                violations.append(
                    f"{rel}: differs from fresh poc-front image "
                    f"(diff={len(content)} bytes, fresh={len(fresh_content)} bytes)"
                )
    finally:
        sh("docker", "rm", "-f", fresh_cid, check=False, timeout=30)
    return violations, fresh_cid


def _restore_front3() -> dict[str, Any]:
    compose("start", TARGET_FRONT, timeout=60)

    def _ssh_and_hostname_ready() -> bool:
        try:
            hn = op_ssh(TARGET_FRONT, "get-instance-hostname", timeout=25).decode("utf-8").strip().lower()
            return hn.endswith(".onion") and len(hn) == 62
        except subprocess.SubprocessError:
            return False

    if not wait_until(_ssh_and_hostname_ready, timeout_s=180, interval_s=4):
        raise RuntimeError(f"timed out waiting for {TARGET_FRONT} sshd and instance hostname after start")

    reg_out = sh(
        sys.executable,
        str(RUNBOOKS_DIR / "register_fronts.py"),
        "--rekey",
        TARGET_FRONT,
        timeout=300,
    ).decode("utf-8", errors="replace").strip()

    def _selfcheck_ok() -> bool:
        try:
            st = front_status(TARGET_FRONT)
            return st.get("selfcheck") == "ok" and bool(st.get("own_intro_points"))
        except Exception:
            return False

    if not wait_until(_selfcheck_ok, timeout_s=150, interval_s=5):
        raise RuntimeError(f"{TARGET_FRONT} selfcheck did not return 'ok' after rekey")

    def _in_master_desc() -> bool:
        try:
            own = front_own_intro_points(TARGET_FRONT)
            m_pts = master_intro_points(via="reader", retries=1, timeout_s=30.0)
            return bool(own & m_pts)
        except Exception:
            return False

    if not wait_until(_in_master_desc, timeout_s=180, interval_s=10):
        raise RuntimeError(f"master descriptor did not include {TARGET_FRONT} intro points after rekey")

    return {"register_output": reg_out}


def main() -> None:
    with scenario("s4_seizure") as data:
        baseline = _load_baseline()
        data["baseline"] = baseline.to_dict()

        master = master_addr()
        data["master_address"] = master

        # 0. Ensure master descriptor reflects all 4 live fronts before simulating seizure.
        def _all_fronts_in_master() -> bool:
            try:
                m_pts = master_intro_points(addr=master, via="reader", retries=1, timeout_s=30.0)
                return all(bool(front_own_intro_points(f) & m_pts) for f in ("front1", "front2", "front3", "front4"))
            except Exception:
                return False

        if not wait_until(_all_fronts_in_master, timeout_s=120, interval_s=5):
            raise RuntimeError("master descriptor did not contain intro points from all 4 fronts before seizure")

        cid = _container_id(TARGET_FRONT)
        data["container_id"] = cid

        # 1. Capture live ephemeral secrets from front3 and master key from op-vault before killing.
        secrets_raw = dexec(TARGET_FRONT, ["cat", "/run/onion/endgame/secrets.conf"], timeout=20)
        endgame_secrets = _parse_endgame_secrets(secrets_raw)
        endgame_key = endgame_secrets.get("KEY", "")
        endgame_salt = endgame_secrets.get("SALT", "")
        endgame_master_key = endgame_secrets.get("MASTER_KEY", "")
        assert endgame_key, "front3 /run/onion/endgame/secrets.conf missing KEY"
        assert endgame_salt, "front3 /run/onion/endgame/secrets.conf missing SALT"

        instance_secret_bytes = dexec(
            TARGET_FRONT,
            ["cat", "/run/onion/instance/hs_ed25519_secret_key"],
            timeout=20,
        )
        assert len(instance_secret_bytes) >= 64, (
            f"unexpected front3 hs_ed25519_secret_key size: {len(instance_secret_bytes)}"
        )

        master_key_bytes = dexec(
            "op-vault",
            ["python3", "/opt/op/vault.py", "export", "master"],
            timeout=30,
        )
        assert len(master_key_bytes) >= 32, f"unexpected master key size: {len(master_key_bytes)}"
        master_key_body = _pem_body_bytes(master_key_bytes)

        tmpdir = Path(tempfile.mkdtemp(prefix="poc-s4-seizure-"))
        killed = False
        try:
            # 2. Simulate abrupt seizure with SIGKILL.
            t_kill = time.monotonic()
            compose("kill", TARGET_FRONT, timeout=30)
            killed = True

            # 3. Measure 50 fresh-reader attempts on master within 5 minutes of kill.
            summary = measure(master, attempts=50, concurrency=5)
            measure_elapsed_s = round(time.monotonic() - t_kill, 2)
            data["measure_elapsed_s"] = measure_elapsed_s
            data["summary"] = summary.to_dict()
            assert measure_elapsed_s <= SEIZURE_MEASURE_WINDOW_S, (
                f"measurement exceeded 5-minute window: {measure_elapsed_s}s"
            )
            assert flood_passes(summary, baseline), (
                f"availability during seizure failed flood_passes: "
                f"under={summary.to_dict()}, baseline={baseline.to_dict()}"
            )

            # 4. Extract docker diff (A/C regular files) + persistent volume tar.
            diff_info = _extract_docker_diff(cid, tmpdir)
            persist_files = _extract_persist_volume(TARGET_VOLUME, tmpdir)
            data["diff_counts"] = {
                "total_diff_entries": diff_info["total_diff_entries"],
                "ac_entries": diff_info["ac_entries"],
                "extracted_diff_files": len(diff_info["extracted_files"]),
                "skipped_dirs_or_special": diff_info["skipped_dirs_or_special"],
                "extracted_persist_files": len(persist_files),
            }

            # 5. Run leakcheck.find_secrets and enforce the 4-prefix allowlist.
            findings = find_secrets(tmpdir)
            allowed_findings: list[dict[str, str]] = []
            disallowed_findings: list[dict[str, str]] = []
            for finding in findings:
                entry = {"path": finding.path, "kind": finding.kind, "detail": finding.detail}
                if finding.path.startswith(ALLOWED_SECRET_PREFIXES):
                    allowed_findings.append(entry)
                else:
                    disallowed_findings.append(entry)

            data["allowed_findings_count"] = len(allowed_findings)
            data["allowed_findings"] = allowed_findings
            data["disallowed_findings"] = disallowed_findings
            assert not disallowed_findings, (
                f"disallowed secret findings outside allowed prefixes: {disallowed_findings}"
            )

            # 6. Exhaustive raw-byte and filename absence scan across all extracted files.
            forbidden_needles: list[tuple[str, bytes]] = [
                ("master_key_bytes", master_key_bytes.strip()),
                ("endgame_KEY", endgame_key.encode("ascii")),
                ("endgame_SALT_assignment", f"SALT={endgame_salt}".encode("ascii")),
                ("instance_hs_ed25519_secret_key", instance_secret_bytes),
            ]
            if master_key_body:
                forbidden_needles.append(("master_key_pem_body", master_key_body))
            if endgame_master_key:
                forbidden_needles.append(("endgame_MASTER_KEY", endgame_master_key.encode("ascii")))
            if len(instance_secret_bytes) > 32:
                forbidden_needles.append(("instance_secret_raw_material", instance_secret_bytes[32:]))

            absent_violations: list[str] = []
            scanned_files = 0
            for path in sorted(tmpdir.rglob("*")):
                if not path.is_file() or path.is_symlink():
                    continue
                scanned_files += 1
                rel = path.relative_to(tmpdir).as_posix()
                name = path.name
                lower_name = name.lower()

                if lower_name.endswith(".auth_private"):
                    absent_violations.append(f"auth_private file present: {rel}")
                if (lower_name.endswith("_admin") or lower_name.endswith("_inbox")) and not lower_name.endswith(".pub"):
                    absent_violations.append(f"operator private key file present: {rel}")
                if lower_name.startswith("access.log"):
                    absent_violations.append(f"access.log file present: {rel}")

                raw = path.read_bytes()
                for label, needle in forbidden_needles:
                    if needle and needle in raw:
                        absent_violations.append(f"{label} found in {rel}")

            data["scanned_files_count"] = scanned_files
            data["absent_violations"] = absent_violations
            assert not absent_violations, f"forbidden artifacts found on seized front: {absent_violations}"

            # 7. Verify /var/log in docker diff has no new/modified non-empty files.
            var_log_violations, _ = _check_var_log_against_fresh_image(diff_info["var_log_files"])
            data["var_log_diff_files"] = sorted(diff_info["var_log_files"].keys())
            data["var_log_violations"] = var_log_violations
            assert not var_log_violations, f"unexpected non-empty /var/log files: {var_log_violations}"
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
            if killed:
                restore_info = _restore_front3()
                data["restored"] = True
                data["restore"] = restore_info


if __name__ == "__main__":
    main()
