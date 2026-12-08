#!/usr/bin/env python3
"""Host-side runbook: move the blog to the offline backup onion address on balancer-b."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import COMPOSE_FILE, FRONTS, compose, dexec, op_ssh, sh, wait_until  # noqa: E402

RUNBOOKS_DIR = Path(__file__).resolve().parent

_OP_ADMIN_ADD_BALANCER_B_SCRIPT = r"""
import grp
import json
import os
import pwd
import re
import subprocess
import sys
from pathlib import Path

from pocblog.clientauth import auth_file_line, auth_private_line, generate_keypair

payload = json.loads(sys.stdin.read())
name = payload["name"]
admin_onion = payload["admin_onion"].strip().lower()
raw_hk = payload["host_key"].strip().split()
if len(raw_hk) < 2:
    raise RuntimeError(f"invalid SSH host key for {name}: {payload['host_key']!r}")
host_key_line = f"{admin_onion} {raw_hk[0]} {raw_hk[1]}"

home = Path("/home/op")
ssh_dir = home / "ssh"
auth_dir = home / "auth"
tmpl_path = Path("/etc/poc/op-admin/ssh_config.tmpl")
inv_path = home / "inventory.json"

tor_uid = pwd.getpwnam("debian-tor").pw_uid
tor_gid = grp.getgrnam("debian-tor").gr_gid

ssh_dir.mkdir(parents=True, exist_ok=True)
os.chmod(ssh_dir, 0o700)
auth_dir.mkdir(parents=True, exist_ok=True)
os.chown(auth_dir, tor_uid, tor_gid)
os.chmod(auth_dir, 0o700)

priv_path = ssh_dir / f"{name}_admin"
pub_path = ssh_dir / f"{name}_admin.pub"
if not priv_path.is_file():
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(priv_path)],
        check=True,
    )
os.chmod(priv_path, 0o600)
os.chmod(pub_path, 0o644)
admin_pub = pub_path.read_text(encoding="utf-8").strip()

admin_no_suffix = admin_onion[:-6] if admin_onion.endswith(".onion") else admin_onion
pub_b32, priv_b32 = generate_keypair()
auth_priv_path = auth_dir / f"{name}.auth_private"
auth_priv_path.write_text(auth_private_line(admin_no_suffix, priv_b32) + "\n", encoding="utf-8")
os.chown(auth_priv_path, tor_uid, tor_gid)
os.chmod(auth_priv_path, 0o600)

# Update ssh/config idempotently (strip any previous block for `name` before appending).
ssh_config_path = ssh_dir / "config"
existing_cfg = ssh_config_path.read_text(encoding="utf-8") if ssh_config_path.is_file() else ""
blocks = [b.strip() for b in re.split(r"\n{2,}", existing_cfg) if b.strip()]
kept_blocks = [
    b for b in blocks
    if not b.splitlines()[0].strip().startswith(f"Match originalhost {name} ")
]
tmpl_text = tmpl_path.read_text(encoding="utf-8").strip()
new_block = tmpl_text.replace("__NAME__", name).replace("__ADMIN_ONION__", admin_onion)
kept_blocks.append(new_block)
ssh_config_path.write_text("\n\n".join(kept_blocks) + "\n", encoding="utf-8")
os.chmod(ssh_config_path, 0o600)

# Update known_hosts idempotently (remove old entry for this admin_onion or previous balancer-b onion).
old_onion = None
if inv_path.is_file():
    try:
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
        if isinstance(inv, dict) and isinstance(inv.get(name), dict):
            old_onion = str(inv[name].get("admin_onion", "")).strip().lower() or None
    except Exception:
        pass

known_hosts_path = ssh_dir / "known_hosts"
existing_kh = known_hosts_path.read_text(encoding="utf-8").splitlines() if known_hosts_path.is_file() else []
drop_hosts = {admin_onion}
if old_onion:
    drop_hosts.add(old_onion)
kept_kh = [
    line for line in existing_kh
    if line.strip() and line.strip().split()[0].lower() not in drop_hosts
]
kept_kh.append(host_key_line)
known_hosts_path.write_text("\n".join(kept_kh) + "\n", encoding="utf-8")
os.chmod(known_hosts_path, 0o644)

print(
    json.dumps(
        {
            "admin_pub": admin_pub,
            "operator_auth": auth_file_line(pub_b32),
        },
        sort_keys=True,
    )
)
"""

_BALANCER_HEALTH_AUTH_SCRIPT = r"""
import grp
import json
import os
import pwd
import sys
from pathlib import Path

from pocblog.clientauth import auth_file_line, auth_private_line, generate_keypair

health_onions = json.loads(sys.stdin.read())
tor_uid = pwd.getpwnam("debian-tor").pw_uid
tor_gid = grp.getgrnam("debian-tor").gr_gid

auth_dir = Path("/var/lib/poc/health-client-auth")
auth_dir.mkdir(parents=True, exist_ok=True)
os.chown(auth_dir, tor_uid, tor_gid)
os.chmod(auth_dir, 0o700)

public_auths = {}
for front, onion in sorted(health_onions.items()):
    addr = onion.strip().lower()
    no_suffix = addr[:-6] if addr.endswith(".onion") else addr
    pub_b32, priv_b32 = generate_keypair()
    priv_path = auth_dir / f"{front}.auth_private"
    priv_path.write_text(auth_private_line(no_suffix, priv_b32) + "\n", encoding="utf-8")
    os.chown(priv_path, tor_uid, tor_gid)
    os.chmod(priv_path, 0o600)
    public_auths[front] = auth_file_line(pub_b32)

print(json.dumps(public_auths, sort_keys=True))
"""

_UPDATE_INVENTORY_SCRIPT = r"""
import json
import os
import sys
from pathlib import Path

payload = json.loads(sys.stdin.read())
inv_path = Path("/home/op/inventory.json")
inv = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.is_file() else {}
if not isinstance(inv, dict):
    inv = {}

inv["balancer-b"] = {"admin_onion": payload["balancer_b_admin_onion"]}
inv["active_balancer"] = "balancer-b"
inv["master_address"] = payload["new_master"]
inv["backup_address"] = payload["new_backup"]
inv["supersedes"] = payload["old_master"]

inv_path.write_text(json.dumps(inv, indent=2, sort_keys=True) + "\n", encoding="utf-8")
os.chmod(inv_path, 0o644)

state_dir = Path("/home/op/state")
state_dir.mkdir(parents=True, exist_ok=True)
(state_dir / "balancer_status").write_text("ok\n", encoding="utf-8")
planned = state_dir / "planned_reboot"
if planned.exists():
    planned.unlink()
"""


def _read_current_bundle_version() -> int:
    versions: list[int] = []
    for front in FRONTS:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "exec",
                "-T",
                front,
                "curl",
                "-sS",
                "--fail",
                "--max-time",
                "10",
                "http://127.0.0.1:8081/status",
            ],
            capture_output=True,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0:
            continue
        try:
            st = json.loads(proc.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(st, dict) and "bundle_version" in st:
            try:
                versions.append(int(st["bundle_version"]))
            except (TypeError, ValueError):
                pass
    if not versions:
        raise RuntimeError("could not read current bundle_version from any front /status")
    return max(versions)


def _provision_balancer_b(inventory: dict[str, Any]) -> tuple[str, dict[str, str]]:
    compose("up", "-d", "balancer-b", profiles=("move",), timeout=180)

    def _bootstrap_ready() -> bool:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "--profile",
                "move",
                "exec",
                "-T",
                "balancer-b",
                "sh",
                "-c",
                "test -s /var/lib/poc/admin-onion/hostname && test -s /var/lib/poc/ssh/ssh_host_ed25519_key.pub",
            ],
            capture_output=True,
            check=False,
            timeout=20,
        )
        return proc.returncode == 0

    if not wait_until(_bootstrap_ready, timeout_s=120, interval_s=3):
        raise RuntimeError("timed out waiting for balancer-b admin onion and SSH host key")

    bal_b_admin_onion = (
        dexec("balancer-b", ["cat", "/var/lib/poc/admin-onion/hostname"], timeout=20)
        .decode("utf-8")
        .strip()
        .lower()
    )
    bal_b_host_key = (
        dexec("balancer-b", ["cat", "/var/lib/poc/ssh/ssh_host_ed25519_key.pub"], timeout=20)
        .decode("utf-8")
        .strip()
    )

    op_admin_payload = json.dumps(
        {
            "name": "balancer-b",
            "admin_onion": bal_b_admin_onion,
            "host_key": bal_b_host_key,
        }
    ).encode("utf-8")
    pub_materials = json.loads(
        dexec(
            "op-admin",
            ["python3", "-c", _OP_ADMIN_ADD_BALANCER_B_SCRIPT],
            input=op_admin_payload,
            timeout=60,
        ).decode("utf-8")
    )

    # Generate fresh health client-auth keys inside balancer-b (never reusing compromised balancer's keys).
    health_onions = {f: inventory[f]["health_onion"] for f in FRONTS}
    health_public_auths: dict[str, str] = json.loads(
        dexec(
            "balancer-b",
            ["python3", "-c", _BALANCER_HEALTH_AUTH_SCRIPT],
            input=json.dumps(health_onions).encode("utf-8"),
            timeout=60,
        ).decode("utf-8")
    )

    # Install only public admin materials onto balancer-b.
    dexec(
        "balancer-b",
        [
            "sh",
            "-c",
            "mkdir -p /var/lib/poc/admin-onion/authorized_clients "
            "&& cat > /var/lib/poc/admin-onion/authorized_clients/operator.auth "
            "&& chmod 0600 /var/lib/poc/admin-onion/authorized_clients/operator.auth",
        ],
        input=(pub_materials["operator_auth"] + "\n").encode("utf-8"),
        timeout=20,
    )
    dexec(
        "balancer-b",
        [
            "sh",
            "-c",
            "mkdir -p /var/lib/poc/ssh "
            "&& cat > /var/lib/poc/ssh/admin.pub "
            "&& chown root:root /var/lib/poc/ssh/admin.pub "
            "&& chmod 0644 /var/lib/poc/ssh/admin.pub",
        ],
        input=(pub_materials["admin_pub"] + "\n").encode("utf-8"),
        timeout=20,
    )

    # Restart balancer-b so entrypoint chowns tor trees and tor reloads operator.auth & health-client-auth.
    compose("restart", "balancer-b", profiles=("move",), timeout=120)

    # Reload op-admin tor so it picks up /home/op/auth/balancer-b.auth_private.
    dexec("op-admin", ["supervisorctl", "-c", "/etc/poc/op-admin/supervisord.conf", "restart", "tor"], timeout=60)

    def _op_admin_tor_ready() -> bool:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "exec",
                "-T",
                "op-admin",
                "python3",
                "-c",
                "from stem.control import Controller; c=Controller.from_port('127.0.0.1', 9051); c.authenticate(); print(c.get_info('status/bootstrap-phase'))",
            ],
            capture_output=True,
            check=False,
            timeout=20,
        )
        return proc.returncode == 0 and b"PROGRESS=100" in proc.stdout

    if not wait_until(_op_admin_tor_ready, timeout_s=120, interval_s=2):
        raise RuntimeError("op-admin tor did not reach 100% bootstrap after adding balancer-b auth")

    def _bal_b_ssh_ok() -> bool:
        try:
            op_ssh("balancer-b", "ping", timeout=35)
            return True
        except subprocess.SubprocessError:
            return False

    if not wait_until(_bal_b_ssh_ok, timeout_s=180, interval_s=5):
        raise RuntimeError("op-admin SSH to balancer-b did not succeed within 180s")

    return bal_b_admin_onion, health_public_auths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Move the Onion Blog to the offline backup onion address on balancer-b."
    )
    parser.add_argument(
        "--confirmed",
        action="store_true",
        help="Required confirmation flag. Without --confirmed, exits 2 without making changes.",
    )
    args = parser.parse_args(argv)

    if not args.confirmed:
        print("refusing to move address without --confirmed", file=sys.stderr, flush=True)
        return 2

    # 1. Read old master & backup addresses from op-vault and current bundle_version N from fronts.
    vault_status = json.loads(
        dexec("op-vault", ["python3", "/opt/op/vault.py", "status"], timeout=30).decode("utf-8")
    )
    old_master = str(vault_status["master"]).strip().lower()
    old_backup = str(vault_status["backup"]).strip().lower()
    current_version = _read_current_bundle_version()
    next_version = current_version + 1

    inventory = json.loads(
        dexec("op-admin", ["cat", "/home/op/inventory.json"], timeout=20).decode("utf-8")
    )

    # 2. Start and provision balancer-b (SSH key, admin client-auth, fresh health client-auth, known_hosts).
    bal_b_admin_onion, health_public_auths = _provision_balancer_b(inventory)

    # 3. Reprovision the backup key onto balancer-b's tmpfs (explicitly confirmed).
    sh(
        sys.executable,
        str(RUNBOOKS_DIR / "reprovision_master.py"),
        "--key",
        "backup",
        "--target",
        "balancer-b",
        "--confirmed",
        timeout=240,
    )

    # 4. Over SSH via op-admin, update every front's master_address and balancer health auth,
    #    then rekey all fronts onto balancer-b.
    for front in FRONTS:
        front_payload = json.dumps(
            {
                "master_address": old_backup,
                "balancer_auth": health_public_auths[front],
            }
        ).encode("utf-8")
        op_ssh(front, "move-update", input=front_payload, timeout=60)

    sh(
        sys.executable,
        str(RUNBOOKS_DIR / "register_fronts.py"),
        "--rekey",
        "all",
        "--balancer",
        "balancer-b",
        timeout=360,
    )

    # 5. Atomically archive old master as compromised, promote backup -> master, and mint a fresh backup in op-vault (C1).
    promoted = json.loads(
        dexec("op-vault", ["python3", "/opt/op/vault.py", "promote-backup"], timeout=60).decode("utf-8")
    )
    new_backup = str(promoted["new_backup"]).strip().lower()
    if str(promoted["new_master"]).strip().lower() != old_backup:
        raise RuntimeError(f"vault promote-backup mismatch: expected {old_backup}, got {promoted!r}")
    if not (new_backup.endswith(".onion") and len(new_backup) == 62):
        raise RuntimeError(f"vault promote-backup returned invalid backup address: {new_backup!r}")

    # 6. Sign the new address statement and install it in op-build's static site.
    statement_asc = dexec(
        "op-vault",
        [
            "python3",
            "/opt/op/vault.py",
            "sign-statement",
            old_backup,
            new_backup,
            old_master,
        ],
        timeout=30,
    )
    dexec(
        "op-build",
        ["sh", "-c", "cat > /work/site/static/address.txt.asc"],
        input=statement_asc,
        timeout=20,
    )

    # 7. Publish bundle N+1 containing the new signed statement to all fronts.
    sh(
        sys.executable,
        str(RUNBOOKS_DIR / "publish.py"),
        "--version",
        str(next_version),
        timeout=360,
    )

    # 8. Update op-admin inventory.json and reset balancer_status to ok for balancer-b.
    inv_update = json.dumps(
        {
            "balancer_b_admin_onion": bal_b_admin_onion,
            "old_master": old_master,
            "new_master": old_backup,
            "new_backup": new_backup,
        }
    ).encode("utf-8")
    dexec("op-admin", ["python3", "-c", _UPDATE_INVENTORY_SCRIPT], input=inv_update, timeout=30)

    # 9. Emit JSON summary.
    summary = {
        "old_master": old_master,
        "new_master": old_backup,
        "new_backup": new_backup,
        "version": next_version,
        "balancer": "balancer-b",
    }
    print(json.dumps(summary, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
