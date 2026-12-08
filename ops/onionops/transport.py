"""Pluggable compartment transport layer for PoC (Docker), Qubes (qrexec), and Tails (offline USB).

Every privileged boundary from Design §6.7 is preserved:
- `build` holds no keys and has no network.
- `sign` holds only the content-signing key and has no network.
- `vault` holds identity + live/backup master keys and has no network; key exports pass
  strictly through stdout->stdin pipes (Docker exec in PoC, `qrexec-client-vm` with `dom0`
  `ask` policy in Qubes, or explicit offline transfer file in Tails) and are never written
  to disk in `admin`.
- `admin` holds only per-machine SSH/client-auth keys and Tor network access.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
POC_DIR = REPO_ROOT / "poc"
POC_COMPOSE = POC_DIR / "compose.yaml"
POC_LIVE_DIR = REPO_ROOT / "poc-live"
POC_LIVE_COMPOSE = POC_LIVE_DIR / "compose.yaml"
DEFAULT_FRONTS: tuple[str, ...] = ("front1", "front2", "front3", "front4")
_SAFE_TARGET_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_SAFE_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def validate_ssh_dest(target: str, user: str | None = None) -> str:
    """Strictly allowlist SSH/SFTP target & user names to prevent option injection (C8-C1)."""
    if not isinstance(target, str) or not _SAFE_TARGET_RE.fullmatch(target):
        raise ValueError(f"REFUSED: unsafe SSH target name: {target!r}")
    if user is not None:
        if not isinstance(user, str) or not _SAFE_USER_RE.fullmatch(user):
            raise ValueError(f"REFUSED: unsafe SSH user name: {user!r}")
        return f"{user}@{target}"
    return target


def run_cmd(
    cmd: list[str],
    *,
    input: bytes | None = None,
    check: bool = True,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run a local subprocess and raise CalledProcessError with stderr on failure if *check*."""
    proc = subprocess.run(
        cmd,
        input=input,
        capture_output=True,
        check=False,
        timeout=timeout,
        env=env,
    )
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
        raise subprocess.CalledProcessError(
            proc.returncode,
            cmd,
            output=proc.stdout,
            stderr=detail.encode("utf-8", errors="replace"),
        )
    return proc


def wait_until(pred: Callable[[], bool], timeout_s: float, interval_s: float = 5.0) -> bool:
    """Poll *pred* every *interval_s* seconds until truthy or *timeout_s* expires."""
    deadline = time.monotonic() + timeout_s
    while True:
        if pred():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(interval_s, remaining))


@dataclass(frozen=True)
class ProdConfig:
    """Configuration for production `qubes` or `tails` operator modes."""

    mode: str  # "qubes" | "tails"
    admin_home: Path
    tor_socks: str = "127.0.0.1:9050"
    tor_control_host: str = "127.0.0.1"
    tor_control_port: int = 9051
    tor_control_cookie: Path | None = None
    vault_qube: str = "blog-vault"
    sign_qube: str = "blog-sign"
    build_qube: str = "blog-build"
    transfer_dir: Path | None = None  # Tails offline transfer directory
    fronts: tuple[str, ...] = DEFAULT_FRONTS
    active_balancer: str = "balancer"
    slot_seconds: int = 86400
    admin_timeout_s: int = 1800
    service_manager: str = "systemd"  # "systemd" | "supervisor"

    @classmethod
    def from_file(cls, path: Path) -> "ProdConfig":
        raw = json.loads(path.read_text(encoding="utf-8"))
        mode = str(raw.get("mode", "qubes")).strip().lower()
        if mode not in {"qubes", "tails"}:
            raise ValueError(f"unsupported prod mode: {mode!r} (expected 'qubes' or 'tails')")
        fronts_raw = raw.get("fronts", list(DEFAULT_FRONTS))
        fronts = tuple(str(f).strip() for f in fronts_raw if str(f).strip())
        cookie = raw.get("tor_control_cookie")
        transfer = raw.get("transfer_dir")
        return cls(
            mode=mode,
            admin_home=Path(raw.get("admin_home", str(Path.home() / ".onionblog"))).expanduser(),
            tor_socks=str(raw.get("tor_socks", "127.0.0.1:9050")),
            tor_control_host=str(raw.get("tor_control_host", "127.0.0.1")),
            tor_control_port=int(raw.get("tor_control_port", 9051)),
            tor_control_cookie=Path(cookie).expanduser() if cookie else None,
            vault_qube=str(raw.get("vault_qube", "blog-vault")),
            sign_qube=str(raw.get("sign_qube", "blog-sign")),
            build_qube=str(raw.get("build_qube", "blog-build")),
            transfer_dir=Path(transfer).expanduser() if transfer else None,
            fronts=fronts or DEFAULT_FRONTS,
            active_balancer=str(raw.get("active_balancer", "balancer")),
            slot_seconds=int(raw.get("slot_seconds", 86400)),
            admin_timeout_s=int(raw.get("admin_timeout_s", 1800)),
            service_manager=str(raw.get("service_manager", "systemd")),
        )


class Transport(ABC):
    """Abstract interface over PoC Docker compartments vs Production Qubes/Tails compartments."""

    mode_name: str
    service_manager: str  # "supervisor" in PoC, "systemd" in Prod
    slot_seconds: int
    admin_timeout_s: int

    @abstractmethod
    def fronts(self) -> tuple[str, ...]:
        """Configured front host names."""

    @abstractmethod
    def active_balancer(self) -> str:
        """Currently active balancer host alias (e.g. 'balancer' or 'balancer-b')."""

    @abstractmethod
    def ssh(
        self,
        target: str,
        remote_cmd: str,
        *,
        user: str | None = None,
        input: bytes | None = None,
        check: bool = True,
        timeout: float | None = 60.0,
    ) -> bytes:
        """Run allowlisted forced-command *remote_cmd* on *target* via Tor admin SSH (H12)."""

    @abstractmethod
    def sftp_batch(
        self,
        target: str,
        user: str,
        files: dict[str, bytes],
        batch_commands: str,
        *,
        timeout: float = 120.0,
    ) -> None:
        """Stage *files* in volatile admin tmpfs, run *batch_commands* with SFTP, then wipe staging."""

    @abstractmethod
    def admin_python(
        self,
        script: str,
        *args: str,
        input: bytes | None = None,
        check: bool = True,
        timeout: float | None = 90.0,
    ) -> bytes:
        """Execute a Python snippet inside the `admin` compartment (has Tor SOCKS + control port)."""

    @abstractmethod
    def read_admin_file(self, rel_path: str) -> bytes | None:
        """Read a file under admin home (e.g. 'inventory.json', 'state/balancer_status')."""

    @abstractmethod
    def write_admin_file(self, rel_path: str, data: bytes, mode: int = 0o600) -> None:
        """Atomically write a file under admin home."""

    @abstractmethod
    def delete_admin_file(self, rel_path: str) -> None:
        """Remove a file under admin home if present."""

    @abstractmethod
    def reload_admin_tor(self) -> None:
        """Reload/restart admin compartment Tor client so new client-auth keys take effect."""

    @abstractmethod
    def vault_status(self) -> dict[str, Any]:
        """Return `{master, backup, identity_fpr}` from vault (or cached public metadata)."""

    @abstractmethod
    def vault_export_key(self, which: str) -> bytes:
        """Stream raw master or backup Onionbalance key bytes from vault (never cached on admin disk)."""

    @abstractmethod
    def vault_export_identity_pub(self, *, armored: bool = False) -> bytes:
        """Export identity public key bytes from vault."""

    @abstractmethod
    def vault_promote_backup(self) -> dict[str, str]:
        """Atomically archive compromised master.key, promote backup.key -> master.key, and mint a fresh backup (C1)."""

    @abstractmethod
    def vault_sign_statement(self, current: str, backup: str, supersedes: str) -> bytes:
        """Clear-sign a blog-address-statement v1 document in vault."""

    @abstractmethod
    def sign_export_content_pub(self, *, armored: bool = False) -> bytes:
        """Export content-signing public key bytes."""

    @abstractmethod
    def build_site_tar(self, sde: int) -> tuple[int, bytes, bytes]:
        """Run Hugo build + leak checks in `build` compartment. Returns `(rc, tar_bytes, stderr)`."""

    @abstractmethod
    def sign_bundle_tar(self, public_tar: bytes, version: int, sde: int) -> bytes:
        """Pipe *public_tar* into `sign` compartment and return tar containing bundle-N.tar + .sig."""

    @abstractmethod
    def write_build_file(self, rel_site_path: str, data: bytes) -> None:
        """Write a file into the site source tree in `build` (e.g. 'content/posts/foo.md')."""

    @abstractmethod
    def reboot_machine(self, target: str) -> None:
        """Trigger a reboot/restart of *target*."""

    def reload_balancer_ob(self, target: str) -> str:
        """Start or restart Onionbalance on *target* via forced-command allowlist (H12)."""
        return self.ssh(target, "reload-ob", timeout=60).decode("utf-8").strip()


class PoCTransport(Transport):
    """Drives a Docker PoC cluster (`poc/` private tornet OR `poc-live/` real public Tor via bridges)."""

    mode_name = "poc"
    service_manager = "supervisor"
    slot_seconds = 300
    admin_timeout_s = 180

    def __init__(self, compose_file: Path = POC_COMPOSE, *, mode_name: str = "poc") -> None:
        self.compose_file = compose_file
        self.mode_name = mode_name

    def _compose_prefix(self, profiles: tuple[str, ...] = ()) -> list[str]:
        cmd = ["docker", "compose", "-f", str(self.compose_file)]
        for p in profiles:
            cmd.extend(["--profile", p])
        return cmd

    def _profiles_for(self, service: str) -> tuple[str, ...]:
        if service == "balancer-b":
            return ("move",)
        if service in {"rogue", "flood"}:
            return (service,)
        return ()

    def dexec(
        self,
        service: str,
        cmd: list[str],
        *,
        input: bytes | None = None,
        check: bool = True,
        timeout: float | None = None,
    ) -> bytes:
        full = [*self._compose_prefix(self._profiles_for(service)), "exec", "-T", service, *cmd]
        return run_cmd(full, input=input, check=check, timeout=timeout).stdout

    def fronts(self) -> tuple[str, ...]:
        return DEFAULT_FRONTS

    def active_balancer(self) -> str:
        raw = self.read_admin_file("inventory.json")
        if raw:
            try:
                inv = json.loads(raw.decode("utf-8"))
                if isinstance(inv, dict) and inv.get("active_balancer"):
                    return str(inv["active_balancer"]).strip()
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
        return "balancer"

    def ssh(
        self,
        target: str,
        remote_cmd: str,
        *,
        user: str | None = None,
        input: bytes | None = None,
        check: bool = True,
        timeout: float | None = 60.0,
    ) -> bytes:
        dest = validate_ssh_dest(target, user)
        is_live = self.mode_name == "live"
        eff_timeout = max(timeout or 60.0, 75.0) if is_live else timeout
        ssh_cmd = ["ssh", "-F", "/home/op/ssh/config", "-o", "BatchMode=yes"]
        if is_live:
            ssh_cmd.extend(["-o", "ConnectTimeout=45"])
        ssh_cmd.extend(["--", dest, remote_cmd])

        attempts = 3 if is_live else 1
        last_exc: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                return self.dexec(
                    "op-admin",
                    ssh_cmd,
                    input=input,
                    check=check,
                    timeout=eff_timeout,
                )
            except subprocess.TimeoutExpired as exc:
                last_exc = exc
                if attempt < attempts:
                    time.sleep(3)
                    continue
                raise
            except subprocess.CalledProcessError as exc:
                last_exc = exc
                if is_live and exc.returncode == 255 and attempt < attempts:
                    time.sleep(4)
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def sftp_batch(
        self,
        target: str,
        user: str,
        files: dict[str, bytes],
        batch_commands: str,
        *,
        timeout: float = 120.0,
    ) -> None:
        validate_ssh_dest(target, user)
        is_live = self.mode_name == "live"
        eff_timeout = max(timeout, 300.0) if is_live else timeout
        payload = json.dumps(
            {
                "target": target,
                "user": user,
                "files": {k: base64.b64encode(v).decode("ascii") for k, v in files.items()},
                "batch": batch_commands,
                "connect_timeout": 45 if is_live else 30,
                "attempts": 4 if is_live else 3,
            }
        ).encode("utf-8")
        script = r"""
import base64, json, shutil, subprocess, sys, tempfile, time
from pathlib import Path

req = json.loads(sys.stdin.read())
stage = Path(tempfile.mkdtemp(prefix="sftp-", dir="/run/op-admin"))
try:
    for name, b64 in req["files"].items():
        (stage / name).write_bytes(base64.b64decode(b64))
    batch = req["batch"].replace("__STAGE__", str(stage)).encode("utf-8")
    dest = f"{req['user']}@{req['target']}"
    ct = int(req.get("connect_timeout", 30))
    attempts = int(req.get("attempts", 3))
    last_err = ""
    for attempt in range(1, attempts + 1):
        try:
            proc = subprocess.run(
                ["sftp", "-F", "/home/op/ssh/config", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={ct}", "-b", "-", "--", dest],
                input=batch,
                capture_output=True,
                timeout=ct + 45,
            )
        except subprocess.TimeoutExpired:
            last_err = f"sftp timed out after {ct + 45}s"
            if attempt < attempts:
                time.sleep(4)
            continue
        if proc.returncode == 0:
            sys.exit(0)
        last_err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
        if attempt < attempts:
            time.sleep(5)
    raise RuntimeError(f"sftp to {dest} failed: {last_err}")
finally:
    shutil.rmtree(stage, ignore_errors=True)
"""
        self.dexec("op-admin", ["python3", "-c", script], input=payload, timeout=eff_timeout)

    def admin_python(
        self,
        script: str,
        *args: str,
        input: bytes | None = None,
        check: bool = True,
        timeout: float | None = 90.0,
    ) -> bytes:
        return self.dexec(
            "op-admin",
            ["python3", "-c", script, *args],
            input=input,
            check=check,
            timeout=timeout,
        )

    def read_admin_file(self, rel_path: str) -> bytes | None:
        proc = run_cmd(
            [*self._compose_prefix(), "exec", "-T", "op-admin", "cat", f"/home/op/{rel_path}"],
            check=False,
            timeout=20,
        )
        return proc.stdout if proc.returncode == 0 else None

    def write_admin_file(self, rel_path: str, data: bytes, mode: int = 0o600) -> None:
        script = r"""
import os, sys, tempfile
from pathlib import Path
path = Path("/home/op") / sys.argv[1]
mode = int(sys.argv[2], 8)
path.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=".w-", dir=str(path.parent))
try:
    os.fchmod(fd, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(sys.stdin.buffer.read())
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
"""
        self.dexec(
            "op-admin",
            ["python3", "-c", script, rel_path, f"{mode:o}"],
            input=data,
            timeout=20,
        )

    def delete_admin_file(self, rel_path: str) -> None:
        self.dexec("op-admin", ["rm", "-f", f"/home/op/{rel_path}"], timeout=20)

    def reload_admin_tor(self) -> None:
        self.dexec(
            "op-admin",
            ["supervisorctl", "-c", "/etc/poc/op-admin/supervisord.conf", "restart", "tor"],
            timeout=60,
        )

        def bootstrapped() -> bool:
            proc = run_cmd(
                [
                    *self._compose_prefix(),
                    "exec",
                    "-T",
                    "op-admin",
                    "python3",
                    "-c",
                    "from stem.control import Controller; c=Controller.from_port('127.0.0.1', 9051); c.authenticate(); print(c.get_info('status/bootstrap-phase'))",
                ],
                check=False,
                timeout=20,
            )
            return proc.returncode == 0 and b"PROGRESS=100" in proc.stdout

        if not wait_until(bootstrapped, timeout_s=120, interval_s=2):
            raise RuntimeError("op-admin tor failed to bootstrap within 120s")

    def vault_status(self) -> dict[str, Any]:
        out = self.dexec("op-vault", ["python3", "/opt/op/vault.py", "status"], timeout=30)
        return json.loads(out.decode("utf-8"))

    def vault_export_key(self, which: str) -> bytes:
        return self.dexec("op-vault", ["python3", "/opt/op/vault.py", "export", which], timeout=30)

    def vault_export_identity_pub(self, *, armored: bool = False) -> bytes:
        cmd = ["python3", "/opt/op/vault.py", "export-identity-pub"]
        if armored:
            cmd.append("--armored")
        return self.dexec("op-vault", cmd, timeout=30)

    def vault_promote_backup(self) -> dict[str, str]:
        out = self.dexec("op-vault", ["python3", "/opt/op/vault.py", "promote-backup"], timeout=60)
        return json.loads(out.decode("utf-8"))

    def vault_sign_statement(self, current: str, backup: str, supersedes: str) -> bytes:
        return self.dexec(
            "op-vault",
            ["python3", "/opt/op/vault.py", "sign-statement", current, backup, supersedes],
            timeout=30,
        )

    def sign_export_content_pub(self, *, armored: bool = False) -> bytes:
        flag = "--armor" if armored else "--binary"
        return self.dexec(
            "op-sign",
            ["python3", "/opt/op/sign.py", "export-public", flag, "--out", "-"],
            timeout=30,
        )

    def build_site_tar(self, sde: int) -> tuple[int, bytes, bytes]:
        proc = run_cmd(
            [
                *self._compose_prefix(),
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
            check=False,
            timeout=180,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def sign_bundle_tar(self, public_tar: bytes, version: int, sde: int) -> bytes:
        return self.dexec(
            "op-sign",
            [
                "python3",
                "/opt/op/sign.py",
                "sign-bundle",
                "--stdin-tar",
                "--version",
                str(version),
                "--sde",
                str(sde),
                "--out-tar-stdout",
            ],
            input=public_tar,
            timeout=180,
        )

    def write_build_file(self, rel_site_path: str, data: bytes) -> None:
        script = r"""
import sys
from pathlib import Path
target = Path("/work/site") / sys.argv[1]
target.parent.mkdir(parents=True, exist_ok=True)
target.write_bytes(sys.stdin.buffer.read())
"""
        self.dexec("op-build", ["python3", "-c", script, rel_site_path], input=data, timeout=20)

    def reboot_machine(self, target: str) -> None:
        run_cmd(
            [*self._compose_prefix(self._profiles_for(target)), "restart", target],
            timeout=120,
        )


class ProdTransport(Transport):
    """Production operator transport for Qubes OS (qrexec) or Multi-Device Tails (transfer dir)."""

    def __init__(self, cfg: ProdConfig) -> None:
        self.cfg = cfg
        self.mode_name = cfg.mode
        self.service_manager = cfg.service_manager
        self.slot_seconds = cfg.slot_seconds
        self.admin_timeout_s = cfg.admin_timeout_s
        self.ssh_config = cfg.admin_home / "ssh" / "config"

    def fronts(self) -> tuple[str, ...]:
        raw = self.read_admin_file("inventory.json")
        if raw:
            try:
                inv = json.loads(raw.decode("utf-8"))
                if isinstance(inv, dict):
                    inv_fronts = sorted(
                        k for k, v in inv.items() if isinstance(v, dict) and v.get("health_onion")
                    )
                    if inv_fronts:
                        return tuple(inv_fronts)
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
        return self.cfg.fronts

    def active_balancer(self) -> str:
        raw = self.read_admin_file("inventory.json")
        if raw:
            try:
                inv = json.loads(raw.decode("utf-8"))
                if isinstance(inv, dict) and inv.get("active_balancer"):
                    return str(inv["active_balancer"]).strip()
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
        return self.cfg.active_balancer

    def ssh(
        self,
        target: str,
        remote_cmd: str,
        *,
        user: str | None = None,
        input: bytes | None = None,
        check: bool = True,
        timeout: float | None = 60.0,
    ) -> bytes:
        dest = validate_ssh_dest(target, user)
        return run_cmd(
            ["ssh", "-F", str(self.ssh_config), "-o", "BatchMode=yes", "--", dest, remote_cmd],
            input=input,
            check=check,
            timeout=timeout,
        ).stdout

    def sftp_batch(
        self,
        target: str,
        user: str,
        files: dict[str, bytes],
        batch_commands: str,
        *,
        timeout: float = 120.0,
    ) -> None:
        import shutil
        import tempfile

        dest = validate_ssh_dest(target, user)
        tmp_base = Path("/dev/shm") if Path("/dev/shm").is_dir() else Path(tempfile.gettempdir())
        stage = Path(tempfile.mkdtemp(prefix="onionblog-sftp-", dir=str(tmp_base)))
        os.chmod(stage, 0o700)
        try:
            for name, content in files.items():
                (stage / name).write_bytes(content)
            batch = batch_commands.replace("__STAGE__", str(stage)).encode("utf-8")
            last_err = ""
            for attempt in range(1, 4):
                proc = run_cmd(
                    ["sftp", "-F", str(self.ssh_config), "-o", "BatchMode=yes", "-b", "-", "--", dest],
                    input=batch,
                    check=False,
                    timeout=min(timeout, 90.0),
                )
                if proc.returncode == 0:
                    return
                last_err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
                if attempt < 3:
                    time.sleep(5)
            raise RuntimeError(f"sftp to {dest} failed after 3 attempts: {last_err}")
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    def admin_python(
        self,
        script: str,
        *args: str,
        input: bytes | None = None,
        check: bool = True,
        timeout: float | None = 90.0,
    ) -> bytes:
        env = os.environ.copy()
        # C9-M2: ensure pocblog is always importable by admin subprocesses even under systemd units.
        pocblog_paths = [str(POC_DIR / "lib")]
        if Path("/opt/pocblog").is_dir():
            pocblog_paths.append("/opt/pocblog")
        existing_pp = env.get("PYTHONPATH", "")
        if existing_pp:
            pocblog_paths.append(existing_pp)
        env["PYTHONPATH"] = os.pathsep.join(pocblog_paths)
        env["ONIONBLOG_TOR_SOCKS"] = self.cfg.tor_socks
        env["ONIONBLOG_TOR_CONTROL_HOST"] = self.cfg.tor_control_host
        env["ONIONBLOG_TOR_CONTROL_PORT"] = str(self.cfg.tor_control_port)
        if self.cfg.tor_control_cookie:
            env["ONIONBLOG_TOR_CONTROL_COOKIE"] = str(self.cfg.tor_control_cookie)
        return run_cmd(
            ["python3", "-c", script, *args],
            input=input,
            check=check,
            timeout=timeout,
            env=env,
        ).stdout

    def read_admin_file(self, rel_path: str) -> bytes | None:
        p = self.cfg.admin_home / rel_path
        return p.read_bytes() if p.is_file() else None

    def write_admin_file(self, rel_path: str, data: bytes, mode: int = 0o600) -> None:
        import tempfile

        path = self.cfg.admin_home / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".w-", dir=str(path.parent))
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def delete_admin_file(self, rel_path: str) -> None:
        p = self.cfg.admin_home / rel_path
        if p.exists():
            p.unlink()

    def reload_admin_tor(self) -> None:
        # In Whonix/Debian admin workstations, reload Tor via systemctl if local, else no-op notice.
        res = run_cmd(["systemctl", "is-active", "tor"], check=False, timeout=15)
        if res.returncode == 0:
            run_cmd(["sudo", "-n", "systemctl", "reload", "tor"], check=False, timeout=30)

    def _qrexec(self, target_qube: str, service: str, *, input: bytes | None = None, timeout: float = 180.0) -> bytes:
        if self.cfg.mode != "qubes":
            raise RuntimeError(
                f"qrexec service {service!r} requires mode='qubes'; in 'tails' mode use the transfer USB directory"
            )
        return run_cmd(
            ["qrexec-client-vm", target_qube, service],
            input=input,
            timeout=timeout,
        ).stdout

    def _require_tails_file(self, name: str, hint: str) -> Path:
        if not self.cfg.transfer_dir:
            raise RuntimeError(f"Tails mode requires 'transfer_dir' in config.json ({hint})")
        p = self.cfg.transfer_dir / name
        if not p.is_file():
            raise FileNotFoundError(f"expected transfer file {p} not found. Run offline step first: {hint}")
        return p

    def vault_status(self) -> dict[str, Any]:
        if self.cfg.mode == "qubes":
            out = self._qrexec(self.cfg.vault_qube, "onionblog.VaultStatus")
            return json.loads(out.decode("utf-8"))
        p = self._require_tails_file("vault_status.json", "vault.py status > <transfer>/vault_status.json")
        return json.loads(p.read_text(encoding="utf-8"))

    def vault_export_key(self, which: str) -> bytes:
        if which not in {"master", "backup"}:
            raise ValueError(f"invalid key selector: {which!r}")
        if self.cfg.mode == "qubes":
            service = "onionblog.VaultExportMaster" if which == "master" else "onionblog.VaultExportBackup"
            return self._qrexec(self.cfg.vault_qube, service)
        # N9: Tails mode refuses plaintext `.key` files on flash wear-leveling; require gpg-encrypted `.key.gpg`.
        plain = self.cfg.transfer_dir / f"{which}.key" if self.cfg.transfer_dir else None
        if plain is not None and plain.is_file():
            raise RuntimeError(
                f"REFUSED: plaintext key file detected on transfer USB ({plain}). "
                f"Encrypt offline with `gpg --symmetric --cipher-algo AES256 -o {which}.key.gpg` and wipe plaintext."
            )
        p = self._require_tails_file(
            f"{which}.key.gpg",
            f"vault.py export {which} | gpg --symmetric --cipher-algo AES256 -o <transfer>/{which}.key.gpg",
        )
        dec = run_cmd(["gpg", "--decrypt", str(p)], timeout=120).stdout
        is_raw = len(dec) == 96 and dec.startswith(b"== ed25519v1-secret: type0 ==\x00\x00\x00")
        is_pem = 64 <= len(dec) <= 512 and b"-----BEGIN PRIVATE KEY-----" in dec
        if not (is_raw or is_pem):
            raise RuntimeError(f"decrypted {p} is not a valid Tor v3 ed25519 secret key (raw or PKCS#8 PEM)")
        return dec

    def vault_export_identity_pub(self, *, armored: bool = False) -> bytes:
        if self.cfg.mode == "qubes":
            svc = "onionblog.VaultExportIdentityAsc" if armored else "onionblog.VaultExportIdentityGpg"
            return self._qrexec(self.cfg.vault_qube, svc)
        ext = "asc" if armored else "gpg"
        # Low-3: in Tails mode, ALWAYS use the admin-workstation pinned trust anchor (`<admin_home>/keys/identity.*`)
        # created during the initial key ceremony — never trust an unpinned keyring from the transfer USB.
        pinned = self.cfg.admin_home / "keys" / f"identity.{ext}"
        if pinned.is_file():
            return pinned.read_bytes()
        raise FileNotFoundError(
            f"REFUSED: admin-pinned identity key {pinned} not found. "
            "Pin identity.gpg and content.gpg during the initial key ceremony with `qubes-kit/tails/pin-keys.sh`."
        )

    def vault_promote_backup(self) -> dict[str, str]:
        if self.cfg.mode == "qubes":
            out = self._qrexec(self.cfg.vault_qube, "onionblog.VaultPromoteBackup")
            return json.loads(out.decode("utf-8"))
        # N9: require fresh, non-stale promoted.json (age <= 3600s) and validate all fields.
        p = self._require_tails_file("promoted.json", "vault.py promote-backup > <transfer>/promoted.json")
        if (time.time() - p.stat().st_mtime) > 3600:
            raise RuntimeError(f"REFUSED: {p} is older than 1 hour (stale transfer file); re-run promote-backup offline")
        data = json.loads(p.read_text(encoding="utf-8"))
        for k in ("old_master", "new_master", "new_backup"):
            v = str(data.get(k, "")).strip().lower()
            if not (v.endswith(".onion") and len(v) == 62):
                raise RuntimeError(f"invalid {k} in {p}: {v!r}")
        return data

    def vault_sign_statement(self, current: str, backup: str, supersedes: str) -> bytes:
        if self.cfg.mode == "qubes":
            # N4: vault derives current/backup/supersedes from its own key state; no untrusted input needed.
            return self._qrexec(self.cfg.vault_qube, "onionblog.VaultSignStatement")
        p = self._require_tails_file(
            "address.txt.asc",
            "vault.py sign-statement --derive > <transfer>/address.txt.asc",
        )
        if (time.time() - p.stat().st_mtime) > 3600:
            raise RuntimeError(f"REFUSED: {p} is older than 1 hour (stale transfer file); re-sign offline")
        raw = p.read_bytes()
        # L-3 / L-F: cryptographically verify address.txt.asc with gpgv against the admin-pinned
        # identity keyring (`<admin_home>/keys/identity.gpg`), NEVER an unpinned keyring from the same USB!
        import tempfile

        pinned_ring = self.cfg.admin_home / "keys" / "identity.gpg"
        if not pinned_ring.is_file():
            raise RuntimeError(
                f"REFUSED: admin-pinned identity keyring not found at {pinned_ring}. "
                "Pin identity.gpg on the admin workstation during initial key ceremony so a tampered transfer USB cannot substitute both key and statement."
            )
        with tempfile.TemporaryDirectory(prefix="onionblog-tails-stmt-") as tmp_str:
            tmp_dir = Path(tmp_str)
            stmt_f = tmp_dir / "address.txt.asc"
            stmt_f.write_bytes(raw)
            vres = run_cmd(
                ["gpgv", "--keyring", str(pinned_ring), "--output", "-", str(stmt_f)],
                check=False,
                timeout=30,
            )
            if vres.returncode != 0:
                detail = vres.stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"REFUSED: {p} failed gpgv verification against pinned {pinned_ring}: {detail}")
            verified_body = vres.stdout.decode("utf-8", errors="replace")

        # N9: verify statement fields match expected current/backup/supersedes before accepting!
        sys.path.insert(0, str(POC_DIR / "lib"))
        from pocblog.statement import parse_statement

        parsed = parse_statement(verified_body)
        exp_sup = None if supersedes.strip().lower() == "none" else supersedes.strip().lower()
        if parsed.current != current.strip().lower() or parsed.backup != backup.strip().lower() or parsed.supersedes != exp_sup:
            raise RuntimeError(
                f"REFUSED: {p} fields (current={parsed.current}, backup={parsed.backup}, supersedes={parsed.supersedes}) "
                f"do not match expected ({current}, {backup}, {exp_sup})"
            )
        return raw

    def sign_export_content_pub(self, *, armored: bool = False) -> bytes:
        if self.cfg.mode == "qubes":
            svc = "onionblog.SignExportPubAsc" if armored else "onionblog.SignExportPubGpg"
            return self._qrexec(self.cfg.sign_qube, svc)
        ext = "asc" if armored else "gpg"
        # Low-3: use admin-workstation pinned trust anchor (`<admin_home>/keys/content.*`).
        pinned = self.cfg.admin_home / "keys" / f"content.{ext}"
        if pinned.is_file():
            return pinned.read_bytes()
        raise FileNotFoundError(
            f"REFUSED: admin-pinned content key {pinned} not found. "
            "Pin identity.gpg and content.gpg during the initial key ceremony with `qubes-kit/tails/pin-keys.sh`."
        )

    def build_site_tar(self, sde: int) -> tuple[int, bytes, bytes]:
        if self.cfg.mode == "qubes":
            proc = run_cmd(
                ["qrexec-client-vm", self.cfg.build_qube, f"onionblog.BuildSite+{sde}"],
                check=False,
                timeout=300,
            )
            return proc.returncode, proc.stdout, proc.stderr
        p = self._require_tails_file(
            "public.tar",
            f"publish.py --sde {sde} --tar-stdout > <transfer>/public.tar",
        )
        return 0, p.read_bytes(), b""

    def sign_bundle_tar(self, public_tar: bytes, version: int, sde: int) -> bytes:
        if self.cfg.mode == "qubes":
            # M-4: blog-sign pulls the unsigned tar directly from blog-build via BuildFetchTar;
            # blog-admin passes NO unsigned content over stdin.
            return self._qrexec(
                self.cfg.sign_qube,
                f"onionblog.SignBundle+{version}-{sde}",
                input=None,
                timeout=300,
            )
        p = self._require_tails_file(
            f"signed-v{version}.tar",
            f"sign.py sign-bundle --stdin-tar --version {version} --sde {sde} --out-tar-stdout < public.tar > signed-v{version}.tar",
        )
        return p.read_bytes()

    def write_build_file(self, rel_site_path: str, data: bytes) -> None:
        if self.cfg.mode == "qubes":
            # M-4: exact path token is placed in the qrexec argument (visible in dom0 ask prompt);
            # only `static/address.txt.asc` is writable from blog-admin.
            token_map = {"static/address.txt.asc": "address_txt_asc"}
            token = token_map.get(rel_site_path.strip())
            if not token:
                raise PermissionError(
                    f"REFUSED: Qubes blog-admin cannot write arbitrary build path {rel_site_path!r}; "
                    f"edit content directly inside blog-build"
                )
            self._qrexec(self.cfg.build_qube, f"onionblog.BuildWriteFile+{token}", input=data)
            return
        if not self.cfg.transfer_dir:
            raise RuntimeError("Tails mode requires transfer_dir")
        out = self.cfg.transfer_dir / "site-updates" / rel_site_path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)

    def reboot_machine(self, target: str) -> None:
        # Trigger detached reboot via forced-command allowlist (H12).
        self.ssh(target, "reboot", check=False, timeout=20)
