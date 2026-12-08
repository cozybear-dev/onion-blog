#!/usr/bin/env python3
"""Forced-command allowlist helper for front VPS `ops` SSH user (H12).

Invoked exclusively via OpenSSH `ForceCommand` -> `sudo -n /usr/local/sbin/onion-ops-helper`.
Rejects any command outside the explicit allowlist; never executes arbitrary shell or Python,
and never exposes private onion keys or EndGame secrets over SSH.
"""

from __future__ import annotations

import base64
import grp
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

_V3_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")
_CLIENT_AUTH_RE = re.compile(r"^descriptor:x25519:[A-Z2-7]{52}$")
_SAFE_FRONT_ENV_KEYS = ("INTRO_DOS", "POW_QUEUE", "VANGUARDS")


def _read_onion_hostname_safe(hostname_path: Path, *, require_root_grandparent: bool = True) -> str:
    """Read a Tor v3 onion hostname strictly via O_DIRECTORY|O_NOFOLLOW + S_ISREG + v3 regex (C6-M1)."""
    parts = hostname_path.parts
    if len(parts) < 3 or parts[0] != "/":
        return ""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow
    cur_fd = -1
    leaf_fd = -1
    try:
        cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        dir_parts = parts[1:-1]
        grandparent_idx = len(dir_parts) - 2
        check_root = require_root_grandparent and os.geteuid() == 0
        for idx, comp in enumerate(dir_parts):
            next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            if check_root and idx == grandparent_idx:
                gst = os.fstat(cur_fd)
                if not stat.S_ISDIR(gst.st_mode) or gst.st_uid != 0:
                    return ""
        leaf_fd = os.open(parts[-1], os.O_RDONLY | nofollow | nonblock, dir_fd=cur_fd)
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 64:
            return ""
        raw = os.read(leaf_fd, 65)
        if len(raw) > 64:
            return ""
    except OSError:
        return ""
    finally:
        if leaf_fd >= 0:
            try:
                os.close(leaf_fd)
            except OSError:
                pass
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass
    try:
        val = raw.decode("ascii").strip().lower()
    except UnicodeDecodeError:
        return ""
    return val if _V3_ONION_RE.fullmatch(val) else ""


def _atomic_write(path: Path, data: str, mode: int = 0o644, uid: int = 0, gid: int = 0) -> None:
    """Atomically write *data* to *path* inside a root-owned directory using fd-based fchown/fchmod (N-2)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    fd_owned = True
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd_owned = False
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _atomic_write_in_dir_fd(dir_fd: int, leaf: str, data: bytes, mode: int, uid: int, gid: int) -> None:
    """Create, fchown/fchmod, fsync, and replace *leaf* strictly inside *dir_fd* without following symlinks (N-2)."""
    tmp_leaf = f".{leaf}.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tfd = os.open(tmp_leaf, flags, mode, dir_fd=dir_fd)
    fd_owned = True
    try:
        os.fchown(tfd, uid, gid)
        os.fchmod(tfd, mode)
        with os.fdopen(tfd, "wb") as fh:
            fd_owned = False
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_leaf, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        if fd_owned:
            try:
                os.close(tfd)
            except OSError:
                pass
        try:
            os.unlink(tmp_leaf, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _is_container_mode() -> bool:
    """Detect container supervisord mode safely (C5-L3): never trust attacker-writable markers."""
    if Path("/etc/onionblog/systemd-mode").is_file():
        return False
    try:
        st = os.lstat("/run/onion/supervisor.sock")
    except OSError:
        return False
    return stat.S_ISSOCK(st.st_mode) and st.st_uid == 0


def _reload_tor_admin() -> None:
    # Use SIGHUP (reload) rather than restart so the active admin-onion SSH circuit stays alive.
    if _is_container_mode():
        subprocess.run(
            ["supervisorctl", "-c", "/run/onion/supervisord.conf", "signal", "HUP", "tor-admin"],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=30,
        )
    else:
        subprocess.run(
            ["systemctl", "reload", "onion-tor-admin.service"],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=30,
        )


def _cmd_status() -> int:
    out: dict[str, object] = {"reachable": True}
    try:
        with urllib.request.urlopen("http://127.0.0.1:8081/status", timeout=5) as resp:
            out["health"] = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        out["health"] = {"error": str(exc)}

    out["instance_hostname"] = _read_onion_hostname_safe(Path("/run/onion/instance/hostname"))
    out["health_hostname"] = _read_onion_hostname_safe(Path("/run/onion/health-onion/hostname"))
    master_path = Path("/var/lib/poc/master_address")
    out["master_address"] = master_path.read_text(encoding="utf-8").strip().lower() if master_path.is_file() else ""

    try:
        du = shutil.disk_usage("/run/onion")
        out["tmpfs_used_mb"] = round(du.used / (1024 * 1024), 1)
        out["tmpfs_total_mb"] = round(du.total / (1024 * 1024), 1)
    except OSError:
        pass

    svcs: dict[str, str] = {}
    if _is_container_mode():
        proc = subprocess.run(
            ["supervisorctl", "-c", "/run/onion/supervisord.conf", "status"],
            capture_output=True, text=True, check=False,
        )
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                svcs[parts[0]] = parts[1]
    else:
        for unit in (
            "onion-tor-public", "onion-tor-admin", "onion-tor-close-proxy", "onion-sshd",
            "onion-nginx", "onion-endgame-helper", "onion-health", "onion-activate",
            "onion-selfcheck", "onion-vanguards",
        ):
            proc = subprocess.run(["systemctl", "is-active", f"{unit}.service"], capture_output=True, text=True, check=False)
            svcs[unit] = proc.stdout.strip() or "unknown"
    out["services"] = svcs
    out["policy"] = _read_effective_policy()
    out.update(_read_staging_status(Path("/var/lib/poc/site")))
    print(json.dumps(out, sort_keys=True))
    return 0


def _read_staging_status(site_dir: Path) -> dict[str, object]:
    """Read admin-only staged/rejected bundle status & MANIFEST.json hashes (C9-M1).

    Never exposed over the balancer health onion (`/status`); visible only over admin SSH.
    """
    staged_bundles: dict[str, str] = {}
    rejected_bundles: dict[str, str] = {}
    active_manifest_sha256 = ""

    cur_manifest = site_dir / "current" / "MANIFEST.json"
    try:
        mst = os.stat(cur_manifest)
        if stat.S_ISREG(mst.st_mode) and mst.st_size <= 4 * 1024 * 1024:
            active_manifest_sha256 = hashlib.sha256(cur_manifest.read_bytes()).hexdigest()
    except OSError:
        pass

    staged_dir = site_dir / "staged"
    releases_dir = site_dir / "releases"
    if staged_dir.is_dir():
        try:
            for entry in sorted(staged_dir.iterdir()):
                m = re.fullmatch(r"(\d+)\.json", entry.name)
                if not m:
                    continue
                try:
                    st = os.lstat(entry)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                except OSError:
                    continue
                ver = m.group(1)
                man_path = releases_dir / ver / "MANIFEST.json"
                try:
                    rmst = os.lstat(man_path)
                    if stat.S_ISREG(rmst.st_mode) and rmst.st_size <= 4 * 1024 * 1024:
                        staged_bundles[ver] = hashlib.sha256(man_path.read_bytes()).hexdigest()
                except OSError:
                    continue
        except OSError:
            pass

    rejected_dir = site_dir / "rejected"
    if rejected_dir.is_dir():
        try:
            for entry in sorted(rejected_dir.iterdir()):
                m = re.fullmatch(r"bundle-(\d+)\.tar\.reason", entry.name)
                if not m:
                    continue
                try:
                    st = os.lstat(entry)
                    if stat.S_ISREG(st.st_mode) and st.st_size <= 4096:
                        rejected_bundles[m.group(1)] = entry.read_text(encoding="utf-8", errors="replace").strip()[:256]
                except OSError:
                    continue
        except OSError:
            pass

    return {
        "staged_bundles": staged_bundles,
        "rejected_bundles": rejected_bundles,
        "active_manifest_sha256": active_manifest_sha256,
    }


def _read_effective_policy() -> dict[str, str]:
    env_path = Path("/etc/onionblog/front.env")
    policy: dict[str, str] = {}
    if env_path.is_file():
        for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            policy[k.strip()] = v.strip()
    else:
        for k in ("INTRO_DOS", "POW_QUEUE", "VANGUARDS", "ENDGAME_FILTER", "SLOT_SECONDS"):
            if k in os.environ:
                policy[k] = os.environ[k]

    # Low-2: also inspect the live rendered /run/onion/torrc-public so status reports effective Tor toggles.
    torrc_pub = Path("/run/onion/torrc-public")
    if torrc_pub.is_file():
        try:
            txt = torrc_pub.read_text(encoding="utf-8", errors="replace")
            policy["effective_intro_dos"] = "1" if "HiddenServiceEnableIntroDoSDefense 1" in txt else "0"
            policy["effective_pow_queue"] = "1" if "HiddenServicePoWDefensesEnabled 1" in txt else "0"
            policy["effective_vanguards_lite"] = "1" if "VanguardsLiteEnabled 1" in txt else "0"
        except OSError:
            pass
    return policy


def _cmd_manifest() -> int:
    site_cur = Path("/var/lib/poc/site/current")
    files: dict[str, str] = {}
    signed_artifacts: dict[str, str] = {}
    if site_cur.is_dir():
        for p in sorted(site_cur.rglob("*")):
            if p.is_file() and not p.is_symlink():
                rel = p.relative_to(site_cur).as_posix()
                data = p.read_bytes()
                files[rel] = hashlib.sha256(data).hexdigest()
                if rel in {"address.txt.asc", "MANIFEST.txt.asc", "MANIFEST.json", "keys/identity.asc", "keys/content.asc"} or rel.endswith(("/source.md", "/source.md.asc")):
                    signed_artifacts[rel] = base64.b64encode(data).decode("ascii")
    print(json.dumps({"file_hashes": files, "signed_artifacts": signed_artifacts}, sort_keys=True))
    return 0


def _write_health_auth(auth_line: str) -> None:
    """Write balancer.auth safely using O_DIRECTORY|O_NOFOLLOW dir_fds + fchown/fchmod (N-2a/b)."""
    if not _CLIENT_AUTH_RE.fullmatch(auth_line):
        raise ValueError("invalid balancer client-auth descriptor line")
    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid
    payload = (auth_line + "\n").encode("utf-8")

    # 1. Persistent copy in root-owned /var/lib/poc
    _atomic_write(Path("/var/lib/poc/health-balancer.auth"), auth_line + "\n", mode=0o600, uid=tor_uid, gid=tor_gid)

    # 2. Live ephemeral /run/onion/health-onion/authorized_clients/balancer.auth via O_NOFOLLOW dir_fd chain.
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    run_fd = os.open("/run/onion", dir_flags)
    ho_fd: int | None = None
    ac_fd: int | None = None
    try:
        rst = os.fstat(run_fd)
        if not stat.S_ISDIR(rst.st_mode) or rst.st_uid != 0:
            raise PermissionError("/run/onion must be a root-owned directory")
        try:
            os.mkdir("health-onion", 0o700, dir_fd=run_fd)
        except FileExistsError:
            pass
        ho_fd = os.open("health-onion", dir_flags, dir_fd=run_fd)
        hst = os.fstat(ho_fd)
        if not stat.S_ISDIR(hst.st_mode) or hst.st_uid not in (0, tor_uid):
            raise PermissionError("unexpected ownership on /run/onion/health-onion")
        if hst.st_uid == 0:
            os.fchown(ho_fd, tor_uid, tor_gid)
            os.fchmod(ho_fd, 0o700)

        try:
            os.mkdir("authorized_clients", 0o700, dir_fd=ho_fd)
        except FileExistsError:
            pass
        ac_fd = os.open("authorized_clients", dir_flags, dir_fd=ho_fd)
        ast = os.fstat(ac_fd)
        if not stat.S_ISDIR(ast.st_mode) or ast.st_uid not in (0, tor_uid):
            raise PermissionError("unexpected ownership on authorized_clients")
        os.fchown(ac_fd, tor_uid, tor_gid)
        os.fchmod(ac_fd, 0o700)
        _atomic_write_in_dir_fd(ac_fd, "balancer.auth", payload, mode=0o600, uid=tor_uid, gid=tor_gid)
    finally:
        for fd in (ac_fd, ho_fd, run_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _cmd_set_master_address() -> int:
    addr = sys.stdin.read(256).strip().lower()
    if not _V3_ONION_RE.fullmatch(addr):
        print("invalid master .onion address", file=sys.stderr)
        return 2
    _atomic_write(Path("/var/lib/poc/master_address"), addr + "\n", mode=0o644)
    return 0


def _cmd_set_health_auth() -> int:
    line = sys.stdin.read(256).strip()
    _write_health_auth(line)
    _reload_tor_admin()
    return 0


def _cmd_move_update() -> int:
    req = json.loads(sys.stdin.read(8192))
    master = str(req.get("master_address", "")).strip().lower()
    bal_auth = str(req.get("balancer_auth", "")).strip()
    if not _V3_ONION_RE.fullmatch(master):
        print("invalid master_address", file=sys.stderr)
        return 2
    _atomic_write(Path("/var/lib/poc/master_address"), master + "\n", mode=0o644)
    if bal_auth:
        _write_health_auth(bal_auth)
        _reload_tor_admin()
    print(json.dumps({"ok": True, "master_address": master}))
    return 0


def _parse_bool(val: object) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if isinstance(val, str):
        low = val.strip().lower()
        if low in {"1", "true", "yes", "on"}:
            return True
        if low in {"0", "false", "no", "off", ""}:
            return False
    raise ValueError(f"invalid boolean policy value: {val!r}")


def _cmd_set_policy() -> int:
    req = json.loads(sys.stdin.read(4096))
    if not isinstance(req, dict):
        print("policy payload must be a JSON object", file=sys.stderr)
        return 2
    env_path = Path("/etc/onionblog/front.env")
    if not env_path.parent.is_dir():
        # Container PoC mode uses docker-compose env vars rather than /etc/onionblog/front.env.
        print(json.dumps({"ok": True, "mode": "container", "applied": False, "note": "set container env in compose"}))
        return 0

    # M-6 / H-A / Low-2: merge configured keys into /etc/onionblog/front.env, then ALWAYS render
    # and compare /run/onion/torrc-public against its previous contents so a previously failed
    # render is retried cleanly and status reflects effective applied Tor directives.
    configured_before = {
        k: v
        for k, v in _read_effective_policy().items()
        if not k.startswith("effective_")
    }
    merged = dict(configured_before)
    for k in _SAFE_FRONT_ENV_KEYS:
        if k in req:
            merged[k] = "1" if _parse_bool(req[k]) else "0"
    merged["ENDGAME_FILTER"] = "on"

    env_changed = merged != configured_before
    lines = [f"{k}={merged[k]}" for k in sorted(merged)]
    _atomic_write(env_path, "\n".join(lines) + "\n", mode=0o644)

    reloaded = False
    torrc_changed = False
    if not _is_container_mode():
        torrc_path = Path("/run/onion/torrc-public")
        torrc_before = torrc_path.read_text(encoding="utf-8", errors="replace") if torrc_path.is_file() else ""
        # H-A / C5-I1: NEVER restart onion-prepare.service; re-render torrc-public in-place via
        # `--render-only` and ALWAYS reload tor-public (idempotent SIGHUP) so a prior failed reload recovers.
        subprocess.run(
            ["/usr/bin/python3", "/opt/front/prepare.py", "--render-only"],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=30,
        )
        torrc_after = torrc_path.read_text(encoding="utf-8", errors="replace") if torrc_path.is_file() else ""
        torrc_changed = torrc_after != torrc_before
        subprocess.run(
            ["systemctl", "reload", "onion-tor-public.service"],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=30,
        )
        vg_action = "restart" if merged.get("VANGUARDS", "1") == "1" else "stop"
        subprocess.run(
            ["systemctl", vg_action, "onion-vanguards.service"],
            check=False,
            stdout=subprocess.DEVNULL,
            timeout=30,
        )
        reloaded = True

    print(
        json.dumps(
            {
                "ok": True,
                "changed": env_changed or torrc_changed,
                "reloaded": reloaded,
                "policy": _read_effective_policy(),
            },
            sort_keys=True,
        )
    )
    return 0


def _cmd_reboot() -> int:
    if _is_container_mode():
        # Container mode: restart tor-public + tor-admin to rekey ephemeral onions cleanly.
        subprocess.run(["supervisorctl", "-c", "/run/onion/supervisord.conf", "restart", "tor-public", "tor-admin"], check=False, timeout=30)
        return 0
    subprocess.Popen(["nohup", "sh", "-c", "sleep 2 && systemctl reboot"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return 0


def _cmd_upgrade_tor() -> int:
    if _is_container_mode():
        print("container PoC mode: rebuild Docker images instead of apt-get", file=sys.stderr)
        return 0
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    subprocess.run(["apt-get", "update", "-qq"], check=True, env=env, timeout=300)
    subprocess.run(
        ["apt-get", "upgrade", "-y", "-qq", "-o", "Dpkg::Options::=--force-confold"],
        check=True,
        env=env,
        timeout=600,
    )
    return 0


def main() -> int:
    raw = os.environ.get("SSH_ORIGINAL_COMMAND", "").strip()
    if len(sys.argv) >= 2 and sys.argv[1] == "--exec":
        raw = " ".join(sys.argv[2:]).strip()

    if raw in {"ping", "true"}:
        return 0
    if raw == "status":
        return _cmd_status()
    if raw == "manifest":
        return _cmd_manifest()
    if raw in {"get-instance-hostname", "cat /run/onion/instance/hostname"}:
        val = _read_onion_hostname_safe(Path("/run/onion/instance/hostname"))
        if not val:
            return 1
        print(val)
        return 0
    if raw in {"get-health-hostname", "cat /run/onion/health-onion/hostname"}:
        val = _read_onion_hostname_safe(Path("/run/onion/health-onion/hostname"))
        if not val:
            return 1
        print(val)
        return 0
    if raw in {"get-master-address", "cat /var/lib/poc/master_address"}:
        p = Path("/var/lib/poc/master_address")
        if not p.is_file():
            return 1
        print(p.read_text(encoding="utf-8").strip().lower())
        return 0
    if raw == "set-master-address":
        return _cmd_set_master_address()
    if raw == "set-health-auth":
        return _cmd_set_health_auth()
    if raw == "move-update":
        return _cmd_move_update()
    if raw == "set-policy":
        return _cmd_set_policy()
    if raw == "reboot":
        return _cmd_reboot()
    if raw == "upgrade-tor":
        return _cmd_upgrade_tor()

    print(f"command denied by forced-command allowlist", file=sys.stderr)
    return 126


if __name__ == "__main__":
    raise SystemExit(main())
