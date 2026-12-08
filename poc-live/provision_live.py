#!/usr/bin/env python3
"""Provision the live public-Tor PoC (`poc-live`) strictly through private bridges.

Opsec guarantees:
- Fails closed if ~/.local/share/onion-poc/bridges.conf is missing or has no Bridge lines.
- Zero flood containers or flood traffic (Design §3 anti-goal).
- Throwaway keys and placeholder content ONLY (never carry over to production).
- Air-gapped op-build, op-sign, op-vault (network_mode: none).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LIVE_DIR = Path(__file__).resolve().parent
REPO_ROOT = LIVE_DIR.parent
COMPOSE_FILE = LIVE_DIR / "compose.yaml"
BRIDGES_FILE = Path.home() / ".local" / "share" / "onion-poc" / "bridges.conf"

FRONTS: tuple[str, ...] = ("front1", "front2", "front3", "front4")
ALL_MACHINES: tuple[str, ...] = (*FRONTS, "balancer")
ALL_SERVICES: tuple[str, ...] = (*ALL_MACHINES, "op-build", "op-sign", "op-vault", "op-admin", "reader")
OFFLINE_AND_ADMIN: tuple[str, ...] = ("live-gw", "op-build", "op-sign", "op-vault", "op-admin")
PUBLIC_TOR_DIR_FILES: tuple[str, ...] = (
    "cached-certs",
    "cached-microdesc-consensus",
    "cached-microdescs",
    "cached-microdescs.new",
)
RESET_VOLUMES: tuple[str, ...] = (
    "poc-live_live-gw-cfg",
    "poc-live_live-front1-persist",
    "poc-live_live-front2-persist",
    "poc-live_live-front3-persist",
    "poc-live_live-front4-persist",
    "poc-live_live-balancer-persist",
    "poc-live_live-balancer-b-persist",
    "poc-live_live-opbuild-work",
    "poc-live_live-opsign-home",
    "poc-live_live-opadmin-home",
    "poc-live_live-opvault-home",
    "poc-live_live-reader-home",
)

# Reuse exact setup scripts from poc/runbooks/provision.py so behavior matches 1:1.
sys.path.insert(0, str(REPO_ROOT / "poc" / "runbooks"))
from provision import _BALANCER_HEALTH_AUTH_SCRIPT, _OP_ADMIN_SETUP_SCRIPT  # noqa: E402


def _sh(*args: str, input: bytes | None = None, check: bool = True, timeout: float | None = None) -> bytes:
    proc = subprocess.run(list(args), input=input, capture_output=True, check=False, timeout=timeout)
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
        raise subprocess.CalledProcessError(proc.returncode, list(args), output=proc.stdout, stderr=detail.encode("utf-8"))
    return proc.stdout


def _compose(*args: str, input: bytes | None = None, check: bool = True, timeout: float | None = None) -> bytes:
    return _sh("docker", "compose", "-f", str(COMPOSE_FILE), *args, input=input, check=check, timeout=timeout)


def _dexec(service: str, cmd: list[str], *, input: bytes | None = None, check: bool = True, timeout: float | None = None) -> bytes:
    return _compose("exec", "-T", service, *cmd, input=input, check=check, timeout=timeout)


def _op_ssh(target: str, remote_cmd: str, *, input: bytes | None = None, check: bool = True, timeout: float = 60.0) -> bytes:
    return _dexec(
        "op-admin",
        ["ssh", "-F", "/home/op/ssh/config", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", target, remote_cmd],
        input=input,
        check=check,
        timeout=timeout,
    )


def _wait_until(pred, timeout_s: float, interval_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while True:
        if pred():
            return True
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False
        time.sleep(min(interval_s, rem))


def assert_bridges_configured() -> None:
    """Fail closed if the user's private bridges.conf is missing or empty."""
    if not BRIDGES_FILE.is_file():
        raise SystemExit(
            f"REFUSED: bridge config missing at {BRIDGES_FILE}. "
            "All live public-Tor connections MUST go through private bridges (Design §7.1)."
        )
    has_bridge = any(
        re.match(r"^\s*Bridge\s+\S+", ln)
        for ln in BRIDGES_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    )
    if not has_bridge:
        raise SystemExit(f"REFUSED: {BRIDGES_FILE} contains no 'Bridge ' lines.")


def _reset_stack() -> None:
    _compose("--profile", "move", "rm", "-s", "-f", check=False, timeout=120)
    for vol in RESET_VOLUMES:
        _sh("docker", "volume", "rm", "-f", vol, check=False)


def _already_provisioned() -> bool:
    ps = _compose("ps", "--status", "running", "--services", check=False).decode("utf-8", errors="replace")
    running = {ln.strip() for ln in ps.splitlines() if ln.strip()}
    if "op-admin" not in running:
        return False
    res = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", "op-admin", "cat", "/home/op/inventory.json"],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        return False
    try:
        inv = json.loads(res.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(inv, dict) and set(ALL_MACHINES).issubset(inv.keys())


def _wait_bootstrap_info() -> tuple[dict[str, dict[str, str]], dict[str, str]]:
    def all_ready() -> bool:
        for m in ALL_MACHINES:
            paths = ["/var/lib/poc/ssh/ssh_host_ed25519_key.pub", "/var/lib/poc/admin-onion/hostname"]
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

    if not _wait_until(all_ready, timeout_s=240, interval_s=4):
        raise RuntimeError("timed out waiting for live containers to generate admin/health onions & SSH host keys")

    inventory: dict[str, dict[str, str]] = {}
    host_keys: dict[str, str] = {}
    for m in ALL_MACHINES:
        admin_onion = _dexec(m, ["cat", "/var/lib/poc/admin-onion/hostname"], timeout=20).decode("utf-8").strip().lower()
        hk = _dexec(m, ["cat", "/var/lib/poc/ssh/ssh_host_ed25519_key.pub"], timeout=20).decode("utf-8").strip()
        entry: dict[str, str] = {"admin_onion": admin_onion}
        if m in FRONTS:
            entry["health_onion"] = _dexec(m, ["cat", "/run/onion/health-onion/hostname"], timeout=20).decode("utf-8").strip().lower()
        inventory[m] = entry
        host_keys[m] = hk
    return inventory, host_keys


def _install_public_materials(
    public_materials: dict[str, dict[str, str]],
    health_public_auths: dict[str, str],
    content_gpg: bytes,
    master_addr: str,
) -> None:
    with tempfile.TemporaryDirectory(prefix="poc-live-pub-") as tmp_str:
        tmp = Path(tmp_str)
        cg = tmp / "content.gpg"
        cg.write_bytes(content_gpg)
        os.chmod(cg, 0o644)
        ma = tmp / "master_address"
        ma.write_text(master_addr + "\n", encoding="utf-8")
        os.chmod(ma, 0o644)

        for front in FRONTS:
            fd = tmp / front
            fd.mkdir()
            for fn, val, mode in (
                ("operator.auth", public_materials[front]["operator_auth"] + "\n", 0o600),
                ("balancer.auth", health_public_auths[front] + "\n", 0o600),
                ("admin.pub", public_materials[front]["admin_pub"] + "\n", 0o644),
                ("inbox.pub", public_materials[front]["inbox_pub"] + "\n", 0o644),
            ):
                p = fd / fn
                p.write_text(val, encoding="utf-8")
                os.chmod(p, mode)
            _compose("cp", str(fd / "operator.auth"), f"{front}:/var/lib/poc/admin-onion/authorized_clients/operator.auth", timeout=30)
            _compose("cp", str(fd / "balancer.auth"), f"{front}:/var/lib/poc/health-balancer.auth", timeout=30)
            _compose("cp", str(fd / "admin.pub"), f"{front}:/var/lib/poc/ssh/admin.pub", timeout=30)
            _compose("cp", str(fd / "inbox.pub"), f"{front}:/var/lib/poc/ssh/inbox.pub", timeout=30)
            _compose("cp", str(cg), f"{front}:/var/lib/poc/content.gpg", timeout=30)
            _compose("cp", str(ma), f"{front}:/var/lib/poc/master_address", timeout=30)
            _dexec(
                front,
                [
                    "sh",
                    "-c",
                    "chown root:root /var/lib/poc/ssh/admin.pub /var/lib/poc/ssh/inbox.pub /var/lib/poc/content.gpg /var/lib/poc/master_address "
                    "&& chmod 0644 /var/lib/poc/ssh/admin.pub /var/lib/poc/ssh/inbox.pub /var/lib/poc/content.gpg /var/lib/poc/master_address "
                    "&& chown debian-tor:debian-tor /var/lib/poc/health-balancer.auth && chmod 0600 /var/lib/poc/health-balancer.auth",
                ],
                timeout=20,
            )

        bd = tmp / "balancer"
        bd.mkdir()
        (bd / "operator.auth").write_text(public_materials["balancer"]["operator_auth"] + "\n", encoding="utf-8")
        os.chmod(bd / "operator.auth", 0o600)
        (bd / "admin.pub").write_text(public_materials["balancer"]["admin_pub"] + "\n", encoding="utf-8")
        os.chmod(bd / "admin.pub", 0o644)
        _compose("cp", str(bd / "operator.auth"), "balancer:/var/lib/poc/admin-onion/authorized_clients/operator.auth", timeout=30)
        _compose("cp", str(bd / "admin.pub"), "balancer:/var/lib/poc/ssh/admin.pub", timeout=30)
        _dexec("balancer", ["sh", "-c", "chown root:root /var/lib/poc/ssh/admin.pub && chmod 0644 /var/lib/poc/ssh/admin.pub"], timeout=20)


def _tor_bootstrapped(service: str, port: int = 9051) -> bool:
    res = subprocess.run(
        [
            "docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", service, "python3", "-c",
            f"from stem.control import Controller; c=Controller.from_port('127.0.0.1', {port}); c.authenticate(); print(c.get_info('status/bootstrap-phase'))",
        ],
        capture_output=True,
        check=False,
    )
    return res.returncode == 0 and b"PROGRESS=100" in res.stdout


def _try_collect_public_dircache_from_egress(cache_dir: Path) -> bool:
    """Copy ONLY public, directory-authority-signed Tor consensus/microdesc files from local `egress` if running.

    Never touches state, keys, pt_state, or lock. Returns True when a usable cache was copied.
    """
    chk = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", "egress"],
        capture_output=True,
        text=True,
        check=False,
    )
    if chk.returncode != 0 or chk.stdout.strip() != "true":
        return False
    copied = 0
    for name in PUBLIC_TOR_DIR_FILES:
        res = subprocess.run(
            ["docker", "cp", f"egress:/var/lib/tor/{name}", str(cache_dir / name)],
            capture_output=True,
            check=False,
        )
        if res.returncode == 0 and (cache_dir / name).is_file() and (cache_dir / name).stat().st_size > 0:
            copied += 1
    return (cache_dir / "cached-microdesc-consensus").is_file() and (cache_dir / "cached-microdescs").is_file() and copied >= 2


def _collect_public_dircache_from_service(service: str, data_dir: str, cache_dir: Path) -> bool:
    """Extract ONLY public signed Tor directory cache files from an already-bootstrapped service."""
    for name in PUBLIC_TOR_DIR_FILES:
        res = subprocess.run(
            ["docker", "compose", "-f", str(COMPOSE_FILE), "cp", f"{service}:{data_dir}/{name}", str(cache_dir / name)],
            capture_output=True,
            check=False,
        )
        if res.returncode != 0 and (cache_dir / name).exists():
            pass
    return (cache_dir / "cached-microdesc-consensus").is_file() and (cache_dir / "cached-microdescs").is_file()


def _seed_public_dircache(service: str, data_dir: str, cache_dir: Path) -> None:
    """Seed public signed Tor directory files into *service*:*data_dir* without following symlinks (N17)."""
    names = [
        n
        for n in PUBLIC_TOR_DIR_FILES
        if not (cache_dir / n).is_symlink() and (cache_dir / n).is_file() and (cache_dir / n).stat().st_size > 0
    ]
    if not names:
        return
    tar_bytes = _sh("tar", "-C", str(cache_dir), "-cf", "-", *names, timeout=30)
    quoted = " ".join(f"{data_dir}/{n}" for n in names)
    _dexec(
        service,
        [
            "sh",
            "-c",
            f"mkdir -p {data_dir} && rm -f {quoted} && tar --no-same-owner -C {data_dir} -xf - "
            f"&& for f in {quoted}; do [ -f \"$f\" ] && [ ! -L \"$f\" ] && chown -h debian-tor:debian-tor \"$f\" && chmod 0600 \"$f\"; done",
        ],
        input=tar_bytes,
        timeout=30,
    )


def _seed_fleet_and_wait_live_tor(cache_dir: Path) -> None:
    """Seed public Tor directory cache into fronts & balancer, restart Tor daemons, and verify Tor admin SSH."""
    print("    Seeding public signed Tor directory cache into fronts & balancer (avoids 11x bridge downloads)...", flush=True)
    for front in FRONTS:
        _wait_until(
            lambda f=front: subprocess.run(
                ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", f, "test", "-S", "/run/onion/supervisor.sock"],
                capture_output=True,
                check=False,
            ).returncode == 0,
            timeout_s=60,
            interval_s=1.0,
        )
        _seed_public_dircache(front, "/run/onion/tor-public", cache_dir)
        _seed_public_dircache(front, "/var/lib/poc/tor-admin", cache_dir)
        _dexec(front, ["supervisorctl", "-c", "/run/onion/supervisord.conf", "restart", "tor-public", "tor-admin"], timeout=60)

    _wait_until(
        lambda: subprocess.run(
            ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", "balancer", "test", "-S", "/run/ob/supervisor.sock"],
            capture_output=True,
            check=False,
        ).returncode == 0,
        timeout_s=60,
        interval_s=1.0,
    )
    _seed_public_dircache("balancer", "/var/lib/poc/tor-data", cache_dir)
    _dexec("balancer", ["supervisorctl", "-c", "/etc/poc/balancer/supervisord.conf", "restart", "tor"], timeout=60)

    # Reload op-admin Tor so it picks up the newly generated /home/op/auth/*.auth_private files.
    _seed_public_dircache("op-admin", "/run/op-admin/tor-data", cache_dir)
    _dexec("op-admin", ["supervisorctl", "-c", "/etc/poc/op-admin/supervisord.conf", "restart", "tor"], timeout=60)

    print("    Waiting for op-admin, balancer, and fronts Tor daemons (via bridges) to reach 100% bootstrap...", flush=True)
    targets: list[tuple[str, int]] = [("op-admin", 9051), ("balancer", 9051)]
    for front in FRONTS:
        targets.extend([(front, 9051), (front, 9152)])
    for svc, port in targets:
        if not _wait_until(lambda s=svc, p=port: _tor_bootstrapped(s, p), timeout_s=240, interval_s=3):
            raise RuntimeError(f"{svc}:{port} Tor did not reach 100% bootstrap over bridges within 240s")

    for m in ALL_MACHINES:
        print(f"    Waiting for Tor admin SSH to {m} over real public Tor...", flush=True)

        def ssh_ok(machine: str = m) -> bool:
            try:
                _op_ssh(machine, "ping", timeout=45)
                return True
            except subprocess.SubprocessError:
                return False

        if not _wait_until(ssh_ok, timeout_s=360, interval_s=8):
            raise RuntimeError(f"op-admin SSH to {m} over real public Tor did not succeed within 360s")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision the live public-Tor PoC (bridge-only).")
    parser.add_argument("--reset", action="store_true", help="Tear down poc-live containers/volumes and provision fresh keys.")
    args = parser.parse_args(argv)

    assert_bridges_configured()

    if args.reset:
        _reset_stack()
    elif _already_provisioned():
        print("poc-live already provisioned (inventory.json exists)", flush=True)
        return 0

    print("==> Building poc-live obfs4proxy overlay images (from local poc-* + egress)...", flush=True)
    _compose("build", timeout=180)

    with tempfile.TemporaryDirectory(prefix="poc-live-dircache-") as cache_tmp:
        cache_dir = Path(cache_tmp)

        print("==> Starting bridge-only gateway, air-gapped compartments & op-admin first...", flush=True)
        _compose("up", "-d", "live-gw", timeout=60)
        if not _wait_until(
            lambda: subprocess.run(
                ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", "live-gw", "test", "-s", "/run/gw/bridges-internal.conf"],
                capture_output=True,
                check=False,
            ).returncode == 0,
            timeout_s=30,
            interval_s=1.0,
        ):
            raise RuntimeError("live-gw did not generate /run/gw/bridges-internal.conf within 30s")
        _compose("up", "-d", *OFFLINE_AND_ADMIN, timeout=180)
        _wait_until(
            lambda: subprocess.run(
                ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", "op-admin", "test", "-S", "/run/op-admin/supervisor.sock"],
                capture_output=True,
                check=False,
            ).returncode == 0,
            timeout_s=60,
            interval_s=1.0,
        )

        if _try_collect_public_dircache_from_egress(cache_dir):
            print("    Seeding op-admin with public signed Tor consensus cache from local egress...", flush=True)
            _seed_public_dircache("op-admin", "/run/op-admin/tor-data", cache_dir)
            _dexec("op-admin", ["supervisorctl", "-c", "/etc/poc/op-admin/supervisord.conf", "restart", "tor"], timeout=60)
        else:
            print("    Bootstrapping op-admin Tor alone over bridges to fetch fresh public consensus...", flush=True)

        if not _wait_until(lambda: _tor_bootstrapped("op-admin", 9051), timeout_s=300, interval_s=3):
            raise RuntimeError("op-admin Tor did not reach 100% bootstrap over bridges within 300s")
        _collect_public_dircache_from_service("op-admin", "/run/op-admin/tor-data", cache_dir)

        print("==> Starting front1-front4, balancer, and reader (all Tor traffic via private bridges)...", flush=True)
        _compose("up", "-d", *ALL_MACHINES, "reader", timeout=240)

        # 1. Initialize offline throwaway vault & content-signing keys
        vault_info = json.loads(_dexec("op-vault", ["python3", "/opt/op/vault.py", "init", "--uid", "Live PoC Throwaway Identity <live-poc@invalid>"], timeout=60).decode("utf-8"))
        master_addr = vault_info["master"]
        backup_addr = vault_info["backup"]

        _dexec("op-sign", ["python3", "/opt/op/sign.py", "init", "--uid", "Live PoC Throwaway Content <live-content@invalid>"], timeout=60)
        content_pub_raw = _dexec("op-sign", ["python3", "/opt/op/sign.py", "export-public", "--armor", "--out", "-"], timeout=30)
        certified_content_asc = _dexec("op-vault", ["python3", "/opt/op/vault.py", "certify-content", "-"], input=content_pub_raw, timeout=60)
        _dexec("op-sign", ["python3", "/opt/op/sign.py", "import-cert", "-"], input=certified_content_asc, timeout=30)

        content_gpg = _dexec("op-sign", ["python3", "/opt/op/sign.py", "export-public", "--binary", "--out", "-"], timeout=30)
        identity_asc = _dexec("op-vault", ["python3", "/opt/op/vault.py", "export-identity-pub", "--armored"], timeout=30)
        identity_gpg = _dexec("op-vault", ["python3", "/opt/op/vault.py", "export-identity-pub"], timeout=30)
        statement_asc = _dexec("op-vault", ["python3", "/opt/op/vault.py", "sign-statement", master_addr, backup_addr, "none"], timeout=30)

        # 2. Wait for admin/health onion hostnames and SSH host keys
        inventory, host_keys = _wait_bootstrap_info()

        # 3. Generate per-machine SSH + X25519 client-auth keys inside op-admin
        op_admin_input = json.dumps({
            "machines": list(ALL_MACHINES),
            "fronts": list(FRONTS),
            "inventory": inventory,
            "host_keys": host_keys,
        }).encode("utf-8")
        public_materials = json.loads(_dexec("op-admin", ["python3", "-c", _OP_ADMIN_SETUP_SCRIPT], input=op_admin_input, timeout=60).decode("utf-8"))

        # 4. Generate balancer->front health client-auth keys inside balancer
        health_onions = {f: inventory[f]["health_onion"] for f in FRONTS}
        health_public_auths = json.loads(
            _dexec("balancer", ["python3", "-c", _BALANCER_HEALTH_AUTH_SCRIPT], input=json.dumps(health_onions).encode("utf-8"), timeout=60).decode("utf-8")
        )

        # 5. Install ONLY public materials onto fronts & balancer, then restart to load ob_config & client auth
        _install_public_materials(public_materials, health_public_auths, content_gpg, master_addr)
        _compose("restart", *ALL_MACHINES, timeout=180)

        # 6. Populate op-build workspace & reader identity keyring
        _dexec("op-build", ["sh", "-c", "if [ ! -f /work/site/hugo.toml ]; then rm -rf /work/site && cp -a /opt/op/site /work/site; fi && mkdir -p /work/site/static/keys"], timeout=30)
        _dexec("op-build", ["sh", "-c", "cat > /work/site/static/keys/identity.asc"], input=identity_asc, timeout=20)
        _dexec("op-build", ["sh", "-c", "cat > /work/site/static/keys/content.asc"], input=certified_content_asc, timeout=20)
        _dexec("op-build", ["sh", "-c", "cat > /work/site/static/address.txt.asc"], input=statement_asc, timeout=20)
        _dexec("reader", ["sh", "-c", "mkdir -p /home/reader && cat > /home/reader/identity.gpg && chmod 0644 /home/reader/identity.gpg"], input=identity_gpg, timeout=20)

        # 7. Seed public signed directory cache into fronts/balancer/op-admin and verify Tor admin SSH to all 5 machines
        _seed_fleet_and_wait_live_tor(cache_dir)

    # 8. Refresh initial planned-reboot window
    _dexec(
        "op-admin",
        ["sh", "-c", f"printf '%s\\n' '{int(time.time())}' > /home/op/state/planned_reboot && printf 'ok\\n' > /home/op/state/balancer_status"],
        timeout=20,
    )

    print(
        json.dumps(
            {
                "mode": "live",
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
