#!/usr/bin/env python3
"""Host-side provisioning runbook: initializes vault, sign, admin, fronts, balancer, and reader keyring."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ALL_MACHINES, COMPOSE_FILE, FRONTS, compose, dexec, op_ssh, sh, wait_until  # noqa: E402

RESET_SERVICES = (
    "front1",
    "front2",
    "front3",
    "front4",
    "balancer",
    "balancer-b",
    "op-build",
    "op-sign",
    "op-vault",
    "op-admin",
    "reader",
    "flood",
    "rogue",
)

RESET_VOLUMES = (
    "poc_front1-persist",
    "poc_front2-persist",
    "poc_front3-persist",
    "poc_front4-persist",
    "poc_balancer-persist",
    "poc_balancer-b-persist",
    "poc_opbuild-work",
    "poc_opsign-home",
    "poc_opadmin-home",
    "poc_opvault-home",
    "poc_reader-home",
)

_OP_ADMIN_SETUP_SCRIPT = r"""
import grp
import json
import os
import pwd
import subprocess
import sys
import time
from pathlib import Path

from pocblog.clientauth import auth_file_line, auth_private_line, generate_keypair

payload = json.loads(sys.stdin.read())
machines = payload["machines"]
fronts = set(payload["fronts"])
host_keys = payload["host_keys"]
inventory = payload["inventory"]

home = Path("/home/op")
ssh_dir = home / "ssh"
auth_dir = home / "auth"
state_dir = home / "state"
tmpl_path = Path("/etc/poc/op-admin/ssh_config.tmpl")

tor_uid = pwd.getpwnam("debian-tor").pw_uid
tor_gid = grp.getgrnam("debian-tor").gr_gid

ssh_dir.mkdir(parents=True, exist_ok=True)
os.chmod(ssh_dir, 0o700)
auth_dir.mkdir(parents=True, exist_ok=True)
os.chown(auth_dir, tor_uid, tor_gid)
os.chmod(auth_dir, 0o700)
state_dir.mkdir(parents=True, exist_ok=True)
os.chmod(state_dir, 0o755)

tmpl_text = tmpl_path.read_text(encoding="utf-8").strip()
ssh_config_blocks = []
known_hosts_lines = []
public_materials = {}

def ensure_ssh_keypair(priv_path: Path) -> str:
    pub_path = priv_path.with_name(priv_path.name + ".pub")
    if not priv_path.is_file():
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(priv_path)],
            check=True,
        )
    os.chmod(priv_path, 0o600)
    os.chmod(pub_path, 0o644)
    return pub_path.read_text(encoding="utf-8").strip()

for m in machines:
    admin_onion = inventory[m]["admin_onion"].strip().lower()
    admin_no_suffix = admin_onion[:-6] if admin_onion.endswith(".onion") else admin_onion

    admin_pub = ensure_ssh_keypair(ssh_dir / f"{m}_admin")
    pub_b32, priv_b32 = generate_keypair()

    auth_priv_path = auth_dir / f"{m}.auth_private"
    auth_priv_path.write_text(auth_private_line(admin_no_suffix, priv_b32) + "\n", encoding="utf-8")
    os.chown(auth_priv_path, tor_uid, tor_gid)
    os.chmod(auth_priv_path, 0o600)

    entry = {
        "admin_pub": admin_pub,
        "operator_auth": auth_file_line(pub_b32),
    }

    block = tmpl_text.replace("__NAME__", m).replace("__ADMIN_ONION__", admin_onion)
    ssh_config_blocks.append(block)

    if m in fronts:
        inbox_pub = ensure_ssh_keypair(ssh_dir / f"{m}_inbox")
        entry["inbox_pub"] = inbox_pub
        inbox_block = "\n".join(
            [
                f"Match originalhost {m} user inbox",
                f"    HostName {admin_onion}",
                "    User inbox",
                f"    IdentityFile /home/op/ssh/{m}_inbox",
                "    StrictHostKeyChecking yes",
                "    UserKnownHostsFile /home/op/ssh/known_hosts",
                "    IdentitiesOnly yes",
                "    ProxyCommand nc -X 5 -x 127.0.0.1:9050 %h %p",
                "    ConnectTimeout 30",
                "    ServerAliveInterval 15",
                "    ServerAliveCountMax 3",
            ]
        )
        ssh_config_blocks.append(inbox_block)

    # Pin SSH host key keyed by the machine's admin onion hostname.
    raw_hk = host_keys[m].strip().split()
    if len(raw_hk) < 2:
        raise RuntimeError(f"invalid host key for {m}: {host_keys[m]!r}")
    known_hosts_lines.append(f"{admin_onion} {raw_hk[0]} {raw_hk[1]}")

    public_materials[m] = entry

ssh_config_path = ssh_dir / "config"
ssh_config_path.write_text("\n\n".join(ssh_config_blocks) + "\n", encoding="utf-8")
os.chmod(ssh_config_path, 0o600)

known_hosts_path = ssh_dir / "known_hosts"
known_hosts_path.write_text("\n".join(known_hosts_lines) + "\n", encoding="utf-8")
os.chmod(known_hosts_path, 0o644)

inv_path = home / "inventory.json"
inv_path.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")
os.chmod(inv_path, 0o644)

(state_dir / "balancer_status").write_text("ok\n", encoding="utf-8")
(state_dir / "planned_reboot").write_text(f"{int(time.time())}\n", encoding="utf-8")

print(json.dumps(public_materials, sort_keys=True))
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


def _available_services() -> set[str]:
    # Query compose services across all profiles that might exist.
    out = compose("config", "--services", "--profiles", check=False)
    # Fallback cleanly: just list services with --profile move.
    svc_out = sh(
        "docker",
        "compose",
        "-f",
        str(COMPOSE_FILE),
        "--profile",
        "move",
        "--profile",
        "flood",
        "--profile",
        "rogue",
        "config",
        "--services",
        check=False,
    )
    if not svc_out:
        svc_out = out
    return {line.strip() for line in svc_out.decode("utf-8", errors="replace").splitlines() if line.strip()}


def _reset_stack() -> None:
    defined = _available_services()
    to_remove = [svc for svc in RESET_SERVICES if svc in defined]
    if to_remove:
        sh(
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "--profile",
            "move",
            "--profile",
            "flood",
            "--profile",
            "rogue",
            "rm",
            "-s",
            "-f",
            *to_remove,
            check=False,
        )
    for vol in RESET_VOLUMES:
        sh("docker", "volume", "rm", "-f", vol, check=False)


def _already_provisioned() -> bool:
    ps = compose("ps", "--status", "running", "--services", check=False)
    running = {line.strip() for line in ps.decode("utf-8", errors="replace").splitlines() if line.strip()}
    if "op-admin" not in running:
        return False
    res = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "op-admin",
            "cat",
            "/home/op/inventory.json",
        ],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        return False
    try:
        inv = json.loads(res.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(inv, dict) and set(ALL_MACHINES).issubset(set(inv.keys()))


def _ensure_tornet_and_services() -> None:
    ps = compose("ps", "--status", "running", "--services", check=False)
    running = {line.strip() for line in ps.decode("utf-8", errors="replace").splitlines() if line.strip()}
    if not {"auth1", "auth2", "auth3", "relay"}.issubset(running):
        compose("up", "-d", "tornet-init", "auth1", "auth2", "auth3", "relay", timeout=180)
    compose(
        "up",
        "-d",
        "op-build",
        "op-sign",
        "op-vault",
        "op-admin",
        *ALL_MACHINES,
        timeout=240,
    )


def _read_machine_bootstrap_info() -> tuple[dict[str, dict[str, str]], dict[str, str]]:
    inventory: dict[str, dict[str, str]] = {}
    host_keys: dict[str, str] = {}

    def all_ready() -> bool:
        for m in ALL_MACHINES:
            paths = [
                "/var/lib/poc/ssh/ssh_host_ed25519_key.pub",
                "/var/lib/poc/admin-onion/hostname",
            ]
            if m in FRONTS:
                paths.append("/run/onion/health-onion/hostname")
            cmd = " && ".join(f"test -s {p}" for p in paths)
            res = subprocess.run(
                ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", m, "sh", "-c", cmd],
                capture_output=True,
                check=False,
            )
            if res.returncode != 0:
                return False
        return True

    if not wait_until(all_ready, timeout_s=120, interval_s=3):
        raise RuntimeError("timed out waiting for machines to generate admin/health onions and SSH host keys")

    for m in ALL_MACHINES:
        admin_onion = dexec(m, ["cat", "/var/lib/poc/admin-onion/hostname"], timeout=20).decode("utf-8").strip().lower()
        hk = dexec(m, ["cat", "/var/lib/poc/ssh/ssh_host_ed25519_key.pub"], timeout=20).decode("utf-8").strip()
        entry: dict[str, str] = {"admin_onion": admin_onion}
        if m in FRONTS:
            health_onion = dexec(m, ["cat", "/run/onion/health-onion/hostname"], timeout=20).decode("utf-8").strip().lower()
            entry["health_onion"] = health_onion
        inventory[m] = entry
        host_keys[m] = hk

    return inventory, host_keys


def _cp_to_service(local_path: Path, service: str, remote_path: str) -> None:
    compose("cp", str(local_path), f"{service}:{remote_path}", timeout=30)


def _install_public_materials(
    public_materials: dict[str, dict[str, str]],
    health_public_auths: dict[str, str],
    content_gpg: bytes,
    master_addr: str,
) -> None:
    with tempfile.TemporaryDirectory(prefix="poc-provision-pub-") as tmp_str:
        tmp = Path(tmp_str)
        content_gpg_file = tmp / "content.gpg"
        content_gpg_file.write_bytes(content_gpg)
        os.chmod(content_gpg_file, 0o644)

        master_file = tmp / "master_address"
        master_file.write_text(master_addr + "\n", encoding="utf-8")
        os.chmod(master_file, 0o644)

        for front in FRONTS:
            fdir = tmp / front
            fdir.mkdir()
            op_auth = fdir / "operator.auth"
            op_auth.write_text(public_materials[front]["operator_auth"] + "\n", encoding="utf-8")
            os.chmod(op_auth, 0o600)

            bal_auth = fdir / "balancer.auth"
            bal_auth.write_text(health_public_auths[front] + "\n", encoding="utf-8")
            os.chmod(bal_auth, 0o600)

            admin_pub = fdir / "admin.pub"
            admin_pub.write_text(public_materials[front]["admin_pub"] + "\n", encoding="utf-8")
            os.chmod(admin_pub, 0o644)

            inbox_pub = fdir / "inbox.pub"
            inbox_pub.write_text(public_materials[front]["inbox_pub"] + "\n", encoding="utf-8")
            os.chmod(inbox_pub, 0o644)

            _cp_to_service(op_auth, front, "/var/lib/poc/admin-onion/authorized_clients/operator.auth")
            _cp_to_service(bal_auth, front, "/var/lib/poc/health-balancer.auth")
            _cp_to_service(admin_pub, front, "/var/lib/poc/ssh/admin.pub")
            _cp_to_service(inbox_pub, front, "/var/lib/poc/ssh/inbox.pub")
            _cp_to_service(content_gpg_file, front, "/var/lib/poc/content.gpg")
            _cp_to_service(master_file, front, "/var/lib/poc/master_address")
            dexec(
                front,
                [
                    "sh",
                    "-c",
                    "chown root:root /var/lib/poc/ssh/admin.pub /var/lib/poc/ssh/inbox.pub /var/lib/poc/content.gpg /var/lib/poc/master_address "
                    "&& chmod 0644 /var/lib/poc/ssh/admin.pub /var/lib/poc/ssh/inbox.pub /var/lib/poc/content.gpg /var/lib/poc/master_address",
                ],
                timeout=20,
            )

        bdir = tmp / "balancer"
        bdir.mkdir()
        bal_op_auth = bdir / "operator.auth"
        bal_op_auth.write_text(public_materials["balancer"]["operator_auth"] + "\n", encoding="utf-8")
        os.chmod(bal_op_auth, 0o600)

        bal_admin_pub = bdir / "admin.pub"
        bal_admin_pub.write_text(public_materials["balancer"]["admin_pub"] + "\n", encoding="utf-8")
        os.chmod(bal_admin_pub, 0o644)

        _cp_to_service(bal_op_auth, "balancer", "/var/lib/poc/admin-onion/authorized_clients/operator.auth")
        _cp_to_service(bal_admin_pub, "balancer", "/var/lib/poc/ssh/admin.pub")
        dexec(
            "balancer",
            ["sh", "-c", "chown root:root /var/lib/poc/ssh/admin.pub && chmod 0644 /var/lib/poc/ssh/admin.pub"],
            timeout=20,
        )


def _populate_op_build_site(identity_asc: bytes, content_asc: bytes, statement_asc: bytes) -> None:
    dexec(
        "op-build",
        [
            "sh",
            "-c",
            "if [ ! -f /work/site/hugo.toml ]; then rm -rf /work/site && cp -a /opt/op/site /work/site; fi "
            "&& mkdir -p /work/site/static/keys",
        ],
        timeout=30,
    )
    dexec("op-build", ["sh", "-c", "cat > /work/site/static/keys/identity.asc"], input=identity_asc, timeout=20)
    dexec("op-build", ["sh", "-c", "cat > /work/site/static/keys/content.asc"], input=content_asc, timeout=20)
    dexec("op-build", ["sh", "-c", "cat > /work/site/static/address.txt.asc"], input=statement_asc, timeout=20)


def _install_reader_identity_keyring(identity_gpg: bytes) -> None:
    # Ensure the named volume poc_reader-home exists and contains /home/reader/identity.gpg.
    sh(
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "-v",
        "poc_reader-home:/home/reader",
        "poc-base",
        "sh",
        "-c",
        "mkdir -p /home/reader && cat > /home/reader/identity.gpg && chmod 0644 /home/reader/identity.gpg",
        input=identity_gpg,
        timeout=60,
    )


def _wait_op_admin_tor_and_ssh() -> None:
    dexec("op-admin", ["supervisorctl", "-c", "/etc/poc/op-admin/supervisord.conf", "restart", "tor"], timeout=60)

    def tor_bootstrapped() -> bool:
        res = subprocess.run(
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
        )
        return res.returncode == 0 and b"PROGRESS=100" in res.stdout

    if not wait_until(tor_bootstrapped, timeout_s=120, interval_s=2):
        raise RuntimeError("op-admin tor did not reach 100% bootstrap within 120s")

    for machine in ALL_MACHINES:
        def ssh_ok(m: str = machine) -> bool:
            try:
                op_ssh(m, "ping", timeout=35)
                return True
            except subprocess.SubprocessError:
                return False

        if not wait_until(ssh_ok, timeout_s=180, interval_s=5):
            raise RuntimeError(f"op-admin SSH to {machine} did not succeed within 180s")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision the Onion Blog PoC stack.")
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Tear down PoC containers and persistent volumes (keeping tornet) and provision from scratch.",
    )
    args = parser.parse_args(argv)

    if args.reset:
        _reset_stack()
    elif _already_provisioned():
        print("already provisioned (inventory.json exists)", flush=True)
        return 0

    _ensure_tornet_and_services()

    # 1. Initialize vault and signing keys, certify content key, render initial address statement.
    vault_info = json.loads(dexec("op-vault", ["python3", "/opt/op/vault.py", "init"], timeout=60).decode("utf-8"))
    master_addr = vault_info["master"]
    backup_addr = vault_info["backup"]

    dexec("op-sign", ["python3", "/opt/op/sign.py", "init"], timeout=60)
    content_pub_raw = dexec("op-sign", ["python3", "/opt/op/sign.py", "export-public", "--armor", "--out", "-"], timeout=30)
    certified_content_asc = dexec("op-vault", ["python3", "/opt/op/vault.py", "certify-content", "-"], input=content_pub_raw, timeout=60)
    dexec("op-sign", ["python3", "/opt/op/sign.py", "import-cert", "-"], input=certified_content_asc, timeout=30)

    content_gpg = dexec("op-sign", ["python3", "/opt/op/sign.py", "export-public", "--binary", "--out", "-"], timeout=30)
    identity_asc = dexec("op-vault", ["python3", "/opt/op/vault.py", "export-identity-pub", "--armored"], timeout=30)
    identity_gpg = dexec("op-vault", ["python3", "/opt/op/vault.py", "export-identity-pub"], timeout=30)
    statement_asc = dexec(
        "op-vault",
        ["python3", "/opt/op/vault.py", "sign-statement", master_addr, backup_addr, "none"],
        timeout=30,
    )

    # 2. Wait for machines' initial admin/health onion hostnames and SSH host keys.
    inventory, host_keys = _read_machine_bootstrap_info()

    # 3. Generate operator SSH keys & admin client-auth keys inside op-admin (returning only public parts).
    op_admin_input = json.dumps(
        {
            "machines": list(ALL_MACHINES),
            "fronts": list(FRONTS),
            "inventory": inventory,
            "host_keys": host_keys,
        }
    ).encode("utf-8")
    public_materials = json.loads(
        dexec("op-admin", ["python3", "-c", _OP_ADMIN_SETUP_SCRIPT], input=op_admin_input, timeout=60).decode("utf-8")
    )

    # 4. Generate balancer->front health client-auth keys inside balancer (returning only public parts).
    health_onions = {f: inventory[f]["health_onion"] for f in FRONTS}
    health_public_auths = json.loads(
        dexec(
            "balancer",
            ["python3", "-c", _BALANCER_HEALTH_AUTH_SCRIPT],
            input=json.dumps(health_onions).encode("utf-8"),
            timeout=60,
        ).decode("utf-8")
    )

    # 5. Install ONLY public materials onto fronts and balancer via docker cp.
    _install_public_materials(public_materials, health_public_auths, content_gpg, master_addr)

    # 6. Restart fronts and balancer so Tor reloads authorized_clients, health-client-auth, and ob_config.
    compose("restart", *ALL_MACHINES, timeout=180)

    # 7. Populate op-build persistent workspace and reader identity keyring.
    _populate_op_build_site(identity_asc, certified_content_asc, statement_asc)
    _install_reader_identity_keyring(identity_gpg)

    # 8. Reload op-admin tor and verify SSH reachability to all machines.
    _wait_op_admin_tor_and_ssh()

    # 9. Refresh initial planned-reboot window so immediate reprovision_master.py gets the full 600s.
    dexec(
        "op-admin",
        ["sh", "-c", f"printf '%s\\n' '{int(time.time())}' > /home/op/state/planned_reboot && printf 'ok\\n' > /home/op/state/balancer_status"],
        timeout=20,
    )

    print(
        json.dumps(
            {
                "master": master_addr,
                "backup": backup_addr,
                "identity_fpr": vault_info["identity_fpr"],
                "machines": sorted(inventory.keys()),
            },
            sort_keys=True,
        ),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
