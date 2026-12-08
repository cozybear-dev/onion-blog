#!/usr/bin/env python3
"""Integration check for Task 10: Front core (onions, admin, inbox, activation, health, self-check)."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
POC_DIR = REPO_ROOT / "poc"
COMPOSE_FILE = POC_DIR / "compose.yaml"

STARTUP_TIMEOUT_S = 120
SELFCHECK_TIMEOUT_S = 120
SLOT_SECONDS = 300
REQUIRED_PORTS = {22, 8080, 8081, 9051, 9152}
REQUIRED_STATUS_KEYS = {
    "instance_address",
    "own_intro_points",
    "recent_intro_points",
    "selfcheck",
    "checked_at",
    "bundle_version",
}

FRONT_ENV = {**os.environ, "FRONT_TARGET": "front-test"}


def run(
    cmd: list[str],
    *,
    cwd: Path = REPO_ROOT,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env if env is not None else FRONT_ENV,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def front_exec(
    cmd: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "front1",
            *cmd,
        ],
        input_text=input_text,
        timeout=timeout,
    )


def fail(reason: str) -> int:
    print(f"FAIL check_front: {reason}")
    return 1


def parse_ss_listeners(output: str) -> list[tuple[str, int]]:
    """Parse `ss -Hltn` lines into (host, port) tuples."""
    listeners: list[tuple[str, int]] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        if local.startswith("["):
            host_part, sep, port_str = local.rpartition("]:")
            if not sep:
                raise ValueError(f"cannot parse ss local address: {local!r}")
            host = host_part[1:]
        else:
            host, sep, port_str = local.rpartition(":")
            if not sep:
                raise ValueError(f"cannot parse ss local address: {local!r}")
        listeners.append((host, int(port_str)))
    return listeners


def wait_front_ready(timeout_s: int = STARTUP_TIMEOUT_S) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        st = front_exec(["supervisorctl", "status"], timeout=15)
        ss = front_exec(["ss", "-Hltn"], timeout=15)
        hn = front_exec(["cat", "/run/onion/instance/hostname"], timeout=15)
        if st.returncode in (0, 3) and ss.returncode == 0 and hn.returncode == 0 and hn.stdout.strip().endswith(".onion"):
            states = {
                line.split()[0]: line.split()[1]
                for line in st.stdout.splitlines()
                if len(line.split()) >= 2
            }
            try:
                listeners = parse_ss_listeners(ss.stdout)
            except ValueError as exc:
                last_err = str(exc)
                time.sleep(2)
                continue
            ports = {port for host, port in listeners if host == "127.0.0.1"}
            required_procs = ("tor-public", "tor-admin", "sshd", "nginx", "health", "activate", "selfcheck")
            if all(states.get(p) == "RUNNING" for p in required_procs) and REQUIRED_PORTS.issubset(ports):
                return True, ""
            last_err = f"supervisor={states} ports={sorted(ports)}"
        else:
            last_err = (
                f"supervisorctl rc={st.returncode} out={st.stdout.strip()!r} err={st.stderr.strip()!r}; "
                f"ss rc={ss.returncode}; hn rc={hn.returncode} out={hn.stdout.strip()!r}"
            )
        time.sleep(2)
    return False, last_err


def fetch_status() -> tuple[dict | None, str]:
    res = front_exec(["curl", "-sS", "--fail", "--max-time", "10", "http://127.0.0.1:8081/status"], timeout=20)
    if res.returncode != 0:
        return None, f"curl /status failed rc={res.returncode}: {(res.stderr or res.stdout).strip()}"
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON from /status: {exc}: {res.stdout!r}"
    if not isinstance(data, dict):
        return None, f"expected JSON object from /status, got {type(data).__name__}"
    return data, ""


def make_signed_test_bundle(work_dir: Path) -> tuple[Path, Path, Path]:
    """Generate a throwaway GPG keypair and signed bundle-1.tar inside an offline poc-base container."""
    script = r"""
import os, subprocess, tempfile
from pathlib import Path
from pocblog.bundle import make_bundle

work = Path("/work")
gnupg = Path(tempfile.mkdtemp(prefix="gnupg-"))
os.chmod(gnupg, 0o700)
env = {**os.environ, "GNUPGHOME": str(gnupg)}

batch = (
    "%no-protection\n"
    "Key-Type: eddsa\n"
    "Key-Curve: ed25519\n"
    "Name-Real: PoC Front Test\n"
    "Name-Email: test@example.invalid\n"
    "Expire-Date: 0\n"
    "%commit\n"
)
subprocess.run(["gpg", "--batch", "--gen-key"], input=batch, text=True, env=env, check=True)

keyring = work / "content.gpg"
with keyring.open("wb") as fh:
    subprocess.run(["gpg", "--export"], stdout=fh, env=env, check=True)

site_src = Path(tempfile.mkdtemp(prefix="site-"))
(site_src / "index.html").write_text("<!doctype html><html><body>bundle-v1-ok</body></html>\n", encoding="utf-8")

tar_path = make_bundle(site_src, version=1, out_dir=work, source_date_epoch=1700000000)
sig_path = work / f"{tar_path.name}.sig"
subprocess.run(
    ["gpg", "--batch", "--yes", "--detach-sign", "--output", str(sig_path), str(tar_path)],
    env=env,
    check=True,
)
"""
    res = run(
        [
            "docker",
            "run",
            "--rm",
            "--pull=never",
            "--network",
            "none",
            "-u",
            f"{os.getuid()}:{os.getgid()}",
            "-v",
            f"{work_dir}:/work",
            "poc-base",
            "python3",
            "-c",
            script,
        ],
        timeout=60,
    )
    if res.returncode != 0:
        raise RuntimeError(f"failed to generate signed test bundle: {(res.stderr or res.stdout).strip()}")
    return work_dir / "content.gpg", work_dir / "bundle-1.tar", work_dir / "bundle-1.tar.sig"


def main() -> int:
    # Ensure tornet and front1 (front-test target) are up.
    up_tornet = run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "up",
            "-d",
            "tornet-init",
            "auth1",
            "auth2",
            "auth3",
            "relay",
        ],
        timeout=180,
    )
    if up_tornet.returncode != 0:
        err = (up_tornet.stderr or up_tornet.stdout).strip()
        return fail(f"failed to bring up tornet (rc={up_tornet.returncode}): {err}")

    up_front = run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "up",
            "-d",
            "--force-recreate",
            "front1",
        ],
        timeout=180,
    )
    if up_front.returncode != 0:
        err = (up_front.stderr or up_front.stdout).strip()
        return fail(f"failed to bring up front1 (rc={up_front.returncode}): {err}")

    ok, err = wait_front_ready()
    if not ok:
        return fail(f"front1 did not become ready within {STARTUP_TIMEOUT_S}s: {err}")

    # Verify TEST_IMAGE marker exists in front-test target.
    test_marker = front_exec(["test", "-f", "/etc/poc/TEST_IMAGE"], timeout=15)
    if test_marker.returncode != 0:
        return fail("/etc/poc/TEST_IMAGE missing in front-test image")

    # (a) stat -f -c %T /run/onion is tmpfs, and /run/onion/instance/hs_ed25519_secret_key exists.
    stat_res = front_exec(["stat", "-f", "-c", "%T", "/run/onion"], timeout=15)
    if stat_res.returncode != 0 or stat_res.stdout.strip() != "tmpfs":
        return fail(f"(a) expected /run/onion fstype tmpfs, got rc={stat_res.returncode} out={stat_res.stdout!r}")

    key_res = front_exec(["test", "-f", "/run/onion/instance/hs_ed25519_secret_key"], timeout=15)
    if key_res.returncode != 0:
        return fail("(a) /run/onion/instance/hs_ed25519_secret_key does not exist")

    hn1_res = front_exec(["cat", "/run/onion/instance/hostname"], timeout=15)
    if hn1_res.returncode != 0 or not hn1_res.stdout.strip().endswith(".onion"):
        return fail(f"(a) invalid /run/onion/instance/hostname: {hn1_res.stdout!r}")
    hostname_before = hn1_res.stdout.strip()

    # (b) after docker restart front1, hostname differs.
    cid_res = run(["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "-q", "front1"], timeout=15)
    container_id = cid_res.stdout.strip()
    if cid_res.returncode != 0 or not container_id:
        return fail(f"(b) could not resolve front1 container ID: {cid_res.stderr.strip()}")

    restart_res = run(["docker", "restart", container_id], timeout=90)
    if restart_res.returncode != 0:
        return fail(f"(b) docker restart front1 failed: {(restart_res.stderr or restart_res.stdout).strip()}")

    ok, err = wait_front_ready()
    if not ok:
        return fail(f"(b) front1 did not recover after restart: {err}")

    hn2_res = front_exec(["cat", "/run/onion/instance/hostname"], timeout=15)
    if hn2_res.returncode != 0 or not hn2_res.stdout.strip().endswith(".onion"):
        return fail(f"(b) invalid hostname after restart: {hn2_res.stdout!r}")
    hostname_after = hn2_res.stdout.strip()
    if hostname_after == hostname_before:
        return fail(f"(b) instance hostname did not change after restart: {hostname_after}")

    # (c) ss -Hltn shows only loopback listeners (127.0.0.1, plus Docker's 127.0.0.11 DNS stub).
    ss_res = front_exec(["ss", "-Hltn"], timeout=15)
    if ss_res.returncode != 0:
        return fail(f"(c) ss -Hltn failed: {ss_res.stderr.strip()}")
    try:
        listeners = parse_ss_listeners(ss_res.stdout)
    except ValueError as exc:
        return fail(f"(c) {exc}")

    if not listeners:
        return fail("(c) no listening TCP sockets found")

    bad_listeners = [(h, p) for h, p in listeners if h not in ("127.0.0.1", "127.0.0.11")]
    if bad_listeners:
        return fail(f"(c) non-loopback listeners found: {bad_listeners}")

    loopback_ports = {p for h, p in listeners if h == "127.0.0.1"}
    missing_ports = REQUIRED_PORTS - loopback_ports
    if missing_ports:
        return fail(f"(c) missing required 127.0.0.1 ports {sorted(missing_ports)} (have {sorted(loopback_ports)})")

    # (d) /status returns JSON containing all six keys; wait for selfcheck to complete its first check.
    sc_deadline = time.monotonic() + SELFCHECK_TIMEOUT_S
    status_data: dict | None = None
    last_status_err = ""
    while time.monotonic() < sc_deadline:
        status_data, last_status_err = fetch_status()
        if status_data is not None:
            missing_keys = REQUIRED_STATUS_KEYS - set(status_data.keys())
            if not missing_keys and status_data.get("selfcheck") == "ok" and status_data.get("own_intro_points"):
                break
            last_status_err = f"status={status_data!r}"
        time.sleep(3)

    if status_data is None:
        return fail(f"(d) /status failed: {last_status_err}")
    missing_keys = REQUIRED_STATUS_KEYS - set(status_data.keys())
    if missing_keys:
        return fail(f"(d) /status missing keys {sorted(missing_keys)}: {status_data!r}")
    if status_data.get("instance_address") != hostname_after:
        return fail(f"(d) /status instance_address {status_data.get('instance_address')!r} != {hostname_after!r}")
    if not isinstance(status_data.get("own_intro_points"), list) or not isinstance(status_data.get("recent_intro_points"), list):
        return fail(f"(d) intro point fields must be lists: {status_data!r}")
    if status_data.get("selfcheck") != "ok":
        return fail(f"(d) selfcheck did not reach 'ok' within {SELFCHECK_TIMEOUT_S}s: {status_data!r}")

    # (e) nginx -T contains access_log off, and find / -name 'access.log*' -xdev is empty.
    nginx_t = front_exec(["nginx", "-T"], timeout=20)
    if nginx_t.returncode != 0:
        return fail(f"(e) nginx -T failed rc={nginx_t.returncode}: {(nginx_t.stderr or nginx_t.stdout).strip()}")
    if "access_log off" not in nginx_t.stdout:
        return fail("(e) nginx -T output does not contain 'access_log off'")

    find_res = front_exec(["find", "/", "-name", "access.log*", "-xdev"], timeout=20)
    if find_res.returncode != 0:
        return fail(f"(e) find access.log* failed: {find_res.stderr.strip()}")
    if find_res.stdout.strip():
        return fail(f"(e) unexpected access.log* files found: {find_res.stdout.strip()!r}")

    # (f) sshd -T shows passwordauthentication no, and inbox match block has forcecommand internal-sftp.
    sshd_t = front_exec(["sshd", "-T"], timeout=20)
    if sshd_t.returncode != 0:
        return fail(f"(f) sshd -T failed rc={sshd_t.returncode}: {(sshd_t.stderr or sshd_t.stdout).strip()}")
    sshd_lines = {line.strip().lower() for line in sshd_t.stdout.splitlines()}
    if "passwordauthentication no" not in sshd_lines:
        return fail("(f) sshd -T does not contain 'passwordauthentication no'")

    sshd_inbox = front_exec(["sshd", "-T", "-C", "user=inbox"], timeout=20)
    if sshd_inbox.returncode != 0:
        return fail(f"(f) sshd -T -C user=inbox failed: {(sshd_inbox.stderr or sshd_inbox.stdout).strip()}")
    inbox_lines = {line.strip().lower() for line in sshd_inbox.stdout.splitlines()}
    if "forcecommand internal-sftp" not in inbox_lines:
        return fail("(f) sshd -T -C user=inbox missing 'forcecommand internal-sftp'")
    if "chrootdirectory /srv/inbox-chroot" not in inbox_lines:
        return fail("(f) sshd -T -C user=inbox missing 'chrootdirectory /srv/inbox-chroot'")

    # (g) after docker cp of a signed test bundle into upload/, version becomes 1 after the next slot boundary,
    #     and not before it.
    with tempfile.TemporaryDirectory(prefix="poc-check-front-") as tmp:
        tmp_path = Path(tmp)
        try:
            keyring_path, tar_path, sig_path = make_signed_test_bundle(tmp_path)
        except Exception as exc:
            return fail(f"(g) {exc}")

        try:
            # Reset site state and inbox cleanly to version 0.
            reset_cmd = (
                "rm -rf /var/lib/poc/site/releases/1 /var/lib/poc/site/staged /var/lib/poc/site/version "
                "/srv/inbox-chroot/upload/bundle-* /var/lib/poc/site/rejected && "
                "mkdir -p /var/lib/poc/site/releases/0 && "
                "printf '<!doctype html><html><body>placeholder</body></html>\\n' > /var/lib/poc/site/releases/0/index.html && "
                "ln -sfn releases/0 /var/lib/poc/site/current"
            )
            reset_res = front_exec(["sh", "-c", reset_cmd], timeout=20)
            if reset_res.returncode != 0:
                return fail(f"(g) failed to reset site state: {reset_res.stderr.strip()}")

            # Copy test keyring into front1.
            cp_key = run(["docker", "cp", str(keyring_path), f"{container_id}:/var/lib/poc/content.gpg"], timeout=20)
            if cp_key.returncode != 0:
                return fail(f"(g) docker cp content.gpg failed: {cp_key.stderr.strip()}")

            # Ensure we have >= 40s before the next 300s slot boundary so activate.py stages before the boundary
            # and we can observe version == 0 before the boundary and version == 1 right after.
            now = time.time()
            next_boundary = (math.floor(now / SLOT_SECONDS) + 1) * SLOT_SECONDS
            if next_boundary - now < 40:
                wait_s = (next_boundary - now) + 3.0
                print(f"[check_front] near slot boundary; waiting {wait_s:.1f}s for fresh slot", file=sys.stderr)
                time.sleep(wait_s)
                now = time.time()
                next_boundary = (math.floor(now / SLOT_SECONDS) + 1) * SLOT_SECONDS

            # Copy signature first, then bundle tar (atomic order so activate.py never sees unsigned tar).
            cp_sig = run(["docker", "cp", str(sig_path), f"{container_id}:/srv/inbox-chroot/upload/{sig_path.name}"], timeout=20)
            if cp_sig.returncode != 0:
                return fail(f"(g) docker cp sig failed: {cp_sig.stderr.strip()}")
            cp_tar = run(["docker", "cp", str(tar_path), f"{container_id}:/srv/inbox-chroot/upload/{tar_path.name}"], timeout=20)
            if cp_tar.returncode != 0:
                return fail(f"(g) docker cp tar failed: {cp_tar.stderr.strip()}")

            # Wait up to 30s for activate.py (15s poll) to verify & stage bundle 1.
            staged_deadline = min(time.time() + 30.0, next_boundary - 5.0)
            staged_ok = False
            while time.time() < staged_deadline:
                chk = front_exec(["test", "-f", "/var/lib/poc/site/staged/1.json"], timeout=10)
                if chk.returncode == 0:
                    staged_ok = True
                    break
                time.sleep(2)

            if not staged_ok:
                rej = front_exec(["sh", "-c", "ls -la /srv/inbox-chroot/upload /var/lib/poc/site/rejected 2>&1; cat /var/lib/poc/site/rejected/*.reason 2>/dev/null || true"], timeout=10)
                return fail(f"(g) bundle-1 was not staged before boundary: {rej.stdout.strip()}")

            # Read actual staged_at so we know the exact slot boundary activate_due uses.
            meta_res = front_exec(["cat", "/var/lib/poc/site/staged/1.json"], timeout=10)
            meta = json.loads(meta_res.stdout)
            due_at = (math.floor(float(meta["staged_at"]) / SLOT_SECONDS) + 1) * SLOT_SECONDS

            # Assert version is STILL 0 right after staging (before slot boundary).
            if time.time() < due_at - 3.0:
                st_before, st_err = fetch_status()
                if st_before is None:
                    return fail(f"(g) /status before slot failed: {st_err}")
                if st_before.get("bundle_version") != 0:
                    return fail(f"(g) bundle activated early before slot boundary: {st_before!r}")

            # Wait until 5s before the boundary and verify again that it has NOT activated early.
            pre_check_at = due_at - 5.0
            if time.time() < pre_check_at:
                wait_pre = pre_check_at - time.time()
                print(f"[check_front] waiting {wait_pre:.1f}s until 5s before slot boundary", file=sys.stderr)
                time.sleep(wait_pre)

            if time.time() < due_at - 1.0:
                st_pre, st_err = fetch_status()
                if st_pre is None:
                    return fail(f"(g) /status pre-boundary failed: {st_err}")
                if st_pre.get("bundle_version") != 0:
                    return fail(f"(g) bundle activated before slot boundary (due_at={due_at}, now={time.time()}): {st_pre!r}")

            # Wait past slot boundary and verify version becomes 1 (activate.py runs every 15s).
            post_deadline = due_at + 35.0
            activated = False
            last_ver = None
            while time.time() < post_deadline:
                if time.time() < due_at:
                    time.sleep(min(2.0, max(0.2, due_at - time.time())))
                    continue
                ver_res = front_exec(["sh", "-c", "cat /var/lib/poc/site/version 2>/dev/null || echo 0"], timeout=10)
                last_ver = ver_res.stdout.strip()
                if last_ver == "1":
                    st_after, st_err = fetch_status()
                    if st_after is not None and st_after.get("bundle_version") == 1:
                        activated = True
                        break
                time.sleep(2)

            if not activated:
                return fail(f"(g) version did not become 1 after slot boundary (last_ver={last_ver!r})")

            link_res = front_exec(["readlink", "/var/lib/poc/site/current"], timeout=10)
            if link_res.returncode != 0 or link_res.stdout.strip() != "releases/1":
                return fail(f"(g) expected current -> releases/1, got {link_res.stdout.strip()!r}")
        finally:
            # Clean up test content keyring and test version 1 so front1 stays clean.
            cleanup_cmd = (
                "rm -rf /var/lib/poc/content.gpg /var/lib/poc/site/releases/1 /var/lib/poc/site/staged "
                "/var/lib/poc/site/version /srv/inbox-chroot/upload/bundle-* /var/lib/poc/site/rejected && "
                "mkdir -p /var/lib/poc/site/releases/0 && "
                "printf '<!doctype html><html><body>placeholder</body></html>\\n' > /var/lib/poc/site/releases/0/index.html && "
                "ln -sfn releases/0 /var/lib/poc/site/current"
            )
            front_exec(["sh", "-c", cleanup_cmd], timeout=20)

    print("PASS check_front")
    return 0


if __name__ == "__main__":
    sys.exit(main())
