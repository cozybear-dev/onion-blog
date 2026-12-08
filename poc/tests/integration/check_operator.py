#!/usr/bin/env python3
"""Integration check for Task 14: Operator admin, vault, and runbooks."""

from __future__ import annotations

import json
import math
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
POC_DIR = REPO_ROOT / "poc"
COMPOSE_FILE = POC_DIR / "compose.yaml"
RUNBOOKS_DIR = POC_DIR / "runbooks"
RESULTS_DIR = POC_DIR / "results"
INTRO_POINTS_FILE = RESULTS_DIR / "intro_points.json"

FRONTS = ("front1", "front2", "front3", "front4")
SLOT_SECONDS_POC = 300


def fail(reason: str) -> int:
    print(f"FAIL check_operator: {reason}", flush=True)
    return 1


def run(
    cmd: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float | None = 300,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
    )


def dexec(
    service: str,
    cmd: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float = 90,
) -> subprocess.CompletedProcess[bytes]:
    return run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            service,
            *cmd,
        ],
        input_bytes=input_bytes,
        timeout=timeout,
    )


def run_runbook(script_name: str, *args: str, timeout: float = 600) -> subprocess.CompletedProcess[bytes]:
    script = RUNBOOKS_DIR / script_name
    if not script.is_file():
        raise FileNotFoundError(f"runbook not found: {script}")
    return run([sys.executable, str(script), *args], timeout=timeout)


def wait_until(pred, timeout_s: float, interval_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while True:
        if pred():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(interval_s, remaining))


def parse_ob_config_addresses(yaml_text: str) -> list[str]:
    addrs: list[str] = []
    for raw in yaml_text.splitlines():
        line = raw.strip()
        if line.startswith("- address:"):
            addrs.append(line.split(":", 1)[1].strip().strip('"').strip("'"))
        elif line.startswith("address:"):
            addrs.append(line.split(":", 1)[1].strip().strip('"').strip("'"))
    return addrs


def get_front_instance_addr(front: str) -> str:
    res = dexec(front, ["cat", "/run/onion/instance/hostname"], timeout=30)
    if res.returncode != 0:
        raise RuntimeError(f"failed to read {front} instance hostname: {res.stderr.decode(errors='replace')}")
    return res.stdout.decode("utf-8").strip().lower()


def get_front_status(front: str) -> dict:
    res = dexec(front, ["curl", "-sS", "--fail", "--max-time", "10", "http://127.0.0.1:8081/status"], timeout=20)
    if res.returncode != 0:
        raise RuntimeError(f"failed to read {front} /status: {res.stderr.decode(errors='replace')}")
    return json.loads(res.stdout.decode("utf-8"))


def fetch_descriptor_intro_keys_via_op_admin(onion_addr: str, timeout_s: int = 45) -> list[str] | None:
    script = r"""
import json, queue, sys, time
from stem.control import Controller, EventType
from pocblog.descriptors import intro_auth_keys

addr = sys.argv[1].strip().lower()
timeout_s = float(sys.argv[2])
addr_no_suffix = addr[:-6] if addr.endswith(".onion") else addr

q = queue.Queue()
def on_content(ev):
    ev_addr = (getattr(ev, "address", None) or "").strip().lower()
    if ev_addr != addr_no_suffix:
        return
    desc = getattr(ev, "descriptor", None)
    if desc is not None and len(str(desc).strip()) >= 5:
        q.put(str(desc).strip())
        return
    lines = str(ev).splitlines()
    if len(lines) >= 2:
        body = lines[1:]
        if body and body[-1].strip() in (".", "OK"):
            body = body[:-1]
        text = "\n".join(body).strip()
        if len(text) >= 5:
            q.put(text)

with Controller.from_port(address="127.0.0.1", port=9051) as ctrl:
    ctrl.authenticate()
    ctrl.add_event_listener(on_content, EventType.HS_DESC_CONTENT)
    try:
        resp = ctrl.msg(f"HSFETCH {addr_no_suffix}")
        if not resp.is_ok():
            sys.exit(2)
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                sys.exit(3)
            try:
                body = q.get(timeout=rem)
            except queue.Empty:
                sys.exit(3)
            try:
                keys = sorted(intro_auth_keys(body, addr))
                if keys:
                    print(json.dumps(keys))
                    sys.exit(0)
            except Exception:
                continue
    finally:
        try:
            ctrl.remove_event_listener(on_content)
        except Exception:
            pass
"""
    res = dexec("op-admin", ["python3", "-c", script, onion_addr, str(timeout_s)], timeout=timeout_s + 20)
    if res.returncode != 0:
        return None
    try:
        data = json.loads(res.stdout.decode("utf-8"))
        return list(data) if isinstance(data, list) else None
    except json.JSONDecodeError:
        return None


def get_front_own_intro_keys(front: str) -> set[str]:
    script = r"""
import json, pathlib, sys
from stem.control import Controller
from pocblog.descriptors import intro_auth_keys

addr = pathlib.Path("/run/onion/instance/hostname").read_text(encoding="utf-8").strip().lower()
addr_no_suffix = addr[:-6] if addr.endswith(".onion") else addr
with Controller.from_port(address="127.0.0.1", port=9051) as ctrl:
    ctrl.authenticate()
    desc = ctrl.get_info(f"hs/service/desc/id/{addr_no_suffix}")
keys = sorted(intro_auth_keys(desc, addr))
print(json.dumps(keys))
"""
    res = dexec(front, ["python3", "-c", script], timeout=30)
    if res.returncode != 0:
        return set()
    try:
        return set(json.loads(res.stdout.decode("utf-8")))
    except json.JSONDecodeError:
        return set()


def main() -> int:
    # Step 1: Run provision.py --reset (clean state), verify idempotency with second provision.py,
    # then reprovision_master.py --key master, register_fronts.py, and publish.py --version 1.
    try:
        p_reset = run_runbook("provision.py", "--reset", timeout=420)
    except FileNotFoundError as exc:
        return fail(str(exc))
    if p_reset.returncode != 0:
        return fail(
            f"provision.py --reset exited {p_reset.returncode}: "
            f"{p_reset.stderr.decode(errors='replace').strip() or p_reset.stdout.decode(errors='replace').strip()}"
        )

    # Verify idempotency: running provision.py again does nothing and succeeds.
    inv_before = dexec("op-admin", ["cat", "/home/op/inventory.json"], timeout=30)
    if inv_before.returncode != 0:
        return fail(f"failed to read inventory.json after provision: {inv_before.stderr.decode(errors='replace')}")

    p_idem = run_runbook("provision.py", timeout=120)
    if p_idem.returncode != 0:
        return fail(f"idempotent provision.py exited {p_idem.returncode}: {p_idem.stderr.decode(errors='replace')}")

    inv_after = dexec("op-admin", ["cat", "/home/op/inventory.json"], timeout=30)
    if inv_after.stdout != inv_before.stdout:
        return fail("provision.py was not idempotent: inventory.json changed on second run")

    # Reprovision master key inside initial planned window.
    p_reprov = run_runbook("reprovision_master.py", "--key", "master", timeout=180)
    if p_reprov.returncode != 0:
        return fail(
            f"reprovision_master.py --key master exited {p_reprov.returncode}: "
            f"{p_reprov.stderr.decode(errors='replace').strip() or p_reprov.stdout.decode(errors='replace').strip()}"
        )

    # Register fronts with balancer.
    p_reg = run_runbook("register_fronts.py", timeout=240)
    if p_reg.returncode != 0:
        return fail(
            f"register_fronts.py exited {p_reg.returncode}: "
            f"{p_reg.stderr.decode(errors='replace').strip() or p_reg.stdout.decode(errors='replace').strip()}"
        )

    # Publish version 1 early so the 300s activation slot counts down while (a)-(f) run.
    p_pub = run_runbook("publish.py", "--version", "1", timeout=300)
    if p_pub.returncode != 0:
        return fail(
            f"publish.py --version 1 exited {p_pub.returncode}: "
            f"{p_pub.stderr.decode(errors='replace').strip() or p_pub.stdout.decode(errors='replace').strip()}"
        )
    publish_done_ts = time.time()

    # Wait briefly until all 4 fronts have staged version 1 into /var/lib/poc/site/staged/1.json
    # (or already activated it) so restarting front2 in check (e) cannot lose an unprocessed upload.
    def all_staged_or_active() -> bool:
        for front in FRONTS:
            chk = dexec(
                front,
                [
                    "sh",
                    "-c",
                    "test -f /var/lib/poc/site/staged/1.json || test \"$(cat /var/lib/poc/site/version 2>/dev/null)\" = 1",
                ],
                timeout=15,
            )
            if chk.returncode != 0:
                return False
        return True

    if not wait_until(all_staged_or_active, timeout_s=60, interval_s=3):
        return fail("bundles did not stage into /var/lib/poc/site/staged/1.json on all fronts within 60s")

    # (a) inventory.json has front1-front4 and balancer.
    try:
        inventory = json.loads(inv_after.stdout.decode("utf-8"))
    except json.JSONDecodeError as exc:
        return fail(f"(a) invalid inventory.json: {exc}")

    expected_machines = set(FRONTS) | {"balancer"}
    if not expected_machines.issubset(set(inventory.keys())):
        return fail(f"(a) inventory missing machines: expected {sorted(expected_machines)}, got {sorted(inventory.keys())}")
    for m in expected_machines:
        admin_onion = inventory[m].get("admin_onion", "")
        if not isinstance(admin_onion, str) or not admin_onion.endswith(".onion") or len(admin_onion) != 62:
            return fail(f"(a) invalid admin_onion for {m}: {admin_onion!r}")
    for f in FRONTS:
        health_onion = inventory[f].get("health_onion", "")
        if not isinstance(health_onion, str) or not health_onion.endswith(".onion") or len(health_onion) != 62:
            return fail(f"(a) invalid health_onion for {f}: {health_onion!r}")

    # (b) ssh front1 true works; front1's key against front2 is denied;
    #     with auth/front2.auth_private moved away, connecting to front2's admin onion fails.
    ssh_f1 = dexec("op-admin", ["ssh", "-o", "BatchMode=yes", "front1", "true"], timeout=60)
    if ssh_f1.returncode != 0:
        return fail(f"(b) ssh front1 true failed (rc={ssh_f1.returncode}): {ssh_f1.stderr.decode(errors='replace')}")

    front2_admin_onion = inventory["front2"]["admin_onion"]
    wrong_key = dexec(
        "op-admin",
        [
            "ssh",
            "-F",
            "/dev/null",
            "-o",
            "ProxyCommand=nc -X 5 -x 127.0.0.1:9050 %h %p",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UserKnownHostsFile=/home/op/ssh/known_hosts",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=30",
            "-i",
            "/home/op/ssh/front1_admin",
            f"root@{front2_admin_onion}",
            "true",
        ],
        timeout=60,
    )
    if wrong_key.returncode == 0:
        return fail("(b) front1's SSH key was unexpectedly accepted by front2")

    # Move front2.auth_private away, restart op-admin tor to clear cached client auth/descriptors,
    # assert connecting to front2 fails, then restore and verify recovery.
    move_away = dexec(
        "op-admin",
        [
            "sh",
            "-c",
            "mv /home/op/auth/front2.auth_private /tmp/front2.auth_private.bak && supervisorctl -c /etc/poc/op-admin/supervisord.conf restart tor",
        ],
        timeout=60,
    )
    if move_away.returncode != 0:
        return fail(f"(b) failed to move front2.auth_private away: {move_away.stderr.decode(errors='replace')}")

    try:
        # Wait for op-admin tor to bootstrap again without front2 client auth.
        def op_tor_bootstrapped() -> bool:
            r = dexec(
                "op-admin",
                [
                    "python3",
                    "-c",
                    "from stem.control import Controller; c=Controller.from_port('127.0.0.1', 9051); c.authenticate(); print(c.get_info('status/bootstrap-phase'))",
                ],
                timeout=15,
            )
            return r.returncode == 0 and b"PROGRESS=100" in r.stdout

        if not wait_until(op_tor_bootstrapped, timeout_s=90, interval_s=2):
            return fail("(b) op-admin tor failed to re-bootstrap after removing front2.auth_private")

        no_auth = dexec(
            "op-admin",
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=25", "front2", "ping"],
            timeout=50,
        )
        if no_auth.returncode == 0:
            return fail("(b) connecting to front2 succeeded without auth/front2.auth_private")
    finally:
        dexec(
            "op-admin",
            [
                "sh",
                "-c",
                "if [ -f /tmp/front2.auth_private.bak ]; then "
                "mv /tmp/front2.auth_private.bak /home/op/auth/front2.auth_private && "
                "chown debian-tor:debian-tor /home/op/auth/front2.auth_private && "
                "chmod 0600 /home/op/auth/front2.auth_private && "
                "supervisorctl -c /etc/poc/op-admin/supervisord.conf restart tor; fi",
            ],
            timeout=60,
        )

    def front2_ssh_ok() -> bool:
        r = dexec("op-admin", ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "front2", "ping"], timeout=35)
        return r.returncode == 0

    if not wait_until(front2_ssh_ok, timeout_s=120, interval_s=3):
        return fail("(b) failed to restore SSH access to front2 after restoring front2.auth_private")

    # (c) ssh inbox@front1 true is refused, while sftp put works.
    inbox_ssh = dexec("op-admin", ["ssh", "-o", "BatchMode=yes", "inbox@front1", "true"], timeout=60)
    if inbox_ssh.returncode == 0:
        return fail("(c) ssh inbox@front1 true unexpectedly succeeded")

    sftp_probe = dexec(
        "op-admin",
        [
            "sh",
            "-c",
            "printf 'probe\\n' > /run/op-admin/sftp_probe.part && "
            "sftp -o BatchMode=yes -b - inbox@front1 <<'EOF'\n"
            "put /run/op-admin/sftp_probe.part upload/sftp_probe.part\n"
            "rm upload/sftp_probe.part\n"
            "EOF\n"
            "rc=$?; rm -f /run/op-admin/sftp_probe.part; exit $rc",
        ],
        timeout=60,
    )
    if sftp_probe.returncode != 0:
        return fail(f"(c) sftp put as inbox@front1 failed (rc={sftp_probe.returncode}): {sftp_probe.stderr.decode(errors='replace')}")

    # (d) balancer's config.yaml lists exactly the 4 current instance addresses.
    expected_addrs = {get_front_instance_addr(f) for f in FRONTS}
    cfg_res = dexec("balancer", ["cat", "/run/ob/config.yaml"], timeout=30)
    if cfg_res.returncode != 0:
        return fail(f"(d) failed to read balancer /run/ob/config.yaml: {cfg_res.stderr.decode(errors='replace')}")
    cfg_addrs = parse_ob_config_addresses(cfg_res.stdout.decode("utf-8"))
    if len(cfg_addrs) != 4 or set(cfg_addrs) != expected_addrs:
        return fail(f"(d) config.yaml addresses {sorted(cfg_addrs)} != current fronts {sorted(expected_addrs)}")

    # (e) after docker restart front2 and register_fronts.py, config holds front2's new address and not the old one.
    old_front2 = get_front_instance_addr("front2")
    rst = run(["docker", "compose", "-f", str(COMPOSE_FILE), "restart", "front2"], timeout=120)
    if rst.returncode != 0:
        return fail(f"(e) docker compose restart front2 failed: {rst.stderr.decode(errors='replace')}")

    def front2_new_addr_ready() -> bool:
        try:
            addr = get_front_instance_addr("front2")
            return bool(addr) and addr.endswith(".onion") and addr != old_front2
        except RuntimeError:
            return False

    if not wait_until(front2_new_addr_ready, timeout_s=120, interval_s=3):
        return fail("(e) front2 did not generate a new instance address after restart")
    new_front2 = get_front_instance_addr("front2")

    p_reg2 = run_runbook("register_fronts.py", timeout=240)
    if p_reg2.returncode != 0:
        return fail(
            f"(e) register_fronts.py after front2 restart exited {p_reg2.returncode}: "
            f"{p_reg2.stderr.decode(errors='replace').strip()}"
        )

    cfg_res2 = dexec("balancer", ["cat", "/run/ob/config.yaml"], timeout=30)
    if cfg_res2.returncode != 0:
        return fail(f"(e) failed to read balancer /run/ob/config.yaml after re-register: {cfg_res2.stderr.decode(errors='replace')}")
    cfg_addrs2 = parse_ob_config_addresses(cfg_res2.stdout.decode("utf-8"))
    expected_addrs2 = {get_front_instance_addr(f) for f in FRONTS}
    if old_front2 in cfg_addrs2:
        return fail(f"(e) stale front2 address {old_front2} still present in config.yaml")
    if new_front2 not in cfg_addrs2:
        return fail(f"(e) new front2 address {new_front2} missing from config.yaml")
    if len(cfg_addrs2) != 4 or set(cfg_addrs2) != expected_addrs2:
        return fail(f"(e) config.yaml addresses {sorted(cfg_addrs2)} != expected {sorted(expected_addrs2)}")

    # (f) reader fetch of master descriptor contains at least one intro point from each front's own descriptor.
    vault_status_res = dexec("op-vault", ["python3", "/opt/op/vault.py", "status"], timeout=30)
    if vault_status_res.returncode != 0:
        return fail(f"(f) vault status failed: {vault_status_res.stderr.decode(errors='replace')}")
    master_addr = json.loads(vault_status_res.stdout.decode("utf-8"))["master"]

    recorded_intro_data: dict = {}

    def master_desc_covers_all_fronts() -> bool:
        own_by_front = {f: get_front_own_intro_keys(f) for f in FRONTS}
        if any(not keys for keys in own_by_front.values()):
            return False
        master_keys_list = fetch_descriptor_intro_keys_via_op_admin(master_addr, timeout_s=35)
        if not master_keys_list:
            return False
        master_keys = set(master_keys_list)
        per_front_counts = {f: len(master_keys & own_by_front[f]) for f in FRONTS}
        if all(c >= 1 for c in per_front_counts.values()):
            recorded_intro_data.clear()
            recorded_intro_data.update(
                {
                    "master_address": master_addr,
                    "total_intro_points": len(master_keys),
                    "per_front_counts": per_front_counts,
                    "per_front_own_counts": {f: len(own_by_front[f]) for f in FRONTS},
                    "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )
            return True
        return False

    if not wait_until(master_desc_covers_all_fronts, timeout_s=240, interval_s=10):
        # Collect diagnostics for failure message.
        own_counts = {f: len(get_front_own_intro_keys(f)) for f in FRONTS}
        m_keys = fetch_descriptor_intro_keys_via_op_admin(master_addr, timeout_s=20)
        ob_log = dexec("balancer", ["tail", "-n", "30", "/run/ob/onionbalance.log"], timeout=15).stdout.decode(errors="replace")
        return fail(
            f"(f) master descriptor for {master_addr} did not include intro points from all 4 fronts within 240s; "
            f"own_counts={own_counts}, master_keys={len(m_keys) if m_keys else None}, ob_log_tail={ob_log!r}"
        )

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    INTRO_POINTS_FILE.write_text(json.dumps(recorded_intro_data, indent=2) + "\n", encoding="utf-8")

    # (g) after the next slot, every front's bundle_version is 1.
    next_slot_ts = (math.floor(publish_done_ts / SLOT_SECONDS_POC) + 1) * SLOT_SECONDS_POC
    # Allow up to next_slot_ts + 45s (since activate.py polls every 15s and staging could take up to 15s after publish).
    wait_budget = max(60.0, (next_slot_ts + 60.0) - time.time())

    def all_fronts_at_v1() -> bool:
        for front in FRONTS:
            try:
                st = get_front_status(front)
            except RuntimeError:
                return False
            if st.get("bundle_version") != 1:
                return False
        return True

    if not wait_until(all_fronts_at_v1, timeout_s=wait_budget, interval_s=5):
        versions = {}
        for front in FRONTS:
            try:
                versions[front] = get_front_status(front).get("bundle_version")
            except RuntimeError as exc:
                versions[front] = f"err:{exc}"
        return fail(f"(g) not all fronts reached bundle_version == 1 after slot boundary: {versions}")

    print("PASS check_operator", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
