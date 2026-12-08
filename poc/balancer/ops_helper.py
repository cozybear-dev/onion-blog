#!/usr/bin/env python3
"""Forced-command allowlist helper for balancer VPS `ops` SSH user (H12).

Invoked exclusively via OpenSSH `ForceCommand` -> `sudo -n /usr/local/sbin/onion-ops-helper`.
Strictly write-only for `/run/ob/master.key` (never readable over SSH), enforces dropped.json
filtering on `update-fronts` (N2 / H4), and never permits arbitrary shell or Python execution.
"""

from __future__ import annotations

import grp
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
from pathlib import Path

sys.path.insert(0, "/opt/pocblog")
from pocblog.obconfig import render_ob_config  # noqa: E402

_V3_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")
_SAFE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_TOR_ED25519_SECRET_HEADER = b"== ed25519v1-secret: type0 ==\x00\x00\x00"


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644, uid: int = 0, gid: int = 0) -> None:
    """Atomically write *data* inside a root-owned directory using fd-based fchown/fchmod (N-2)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    fd_owned = True
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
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


def _open_health_auth_dir_fd(tor_uid: int, tor_gid: int) -> int:
    """Open /var/lib/poc/health-client-auth strictly with O_DIRECTORY|O_NOFOLLOW + fchown/fchmod (N-2b)."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    var_fd = os.open("/var/lib/poc", dir_flags)
    try:
        vst = os.fstat(var_fd)
        if not stat.S_ISDIR(vst.st_mode) or vst.st_uid != 0:
            raise PermissionError("/var/lib/poc must be a root-owned directory")
        try:
            os.mkdir("health-client-auth", 0o700, dir_fd=var_fd)
        except FileExistsError:
            pass
        auth_fd = os.open("health-client-auth", dir_flags, dir_fd=var_fd)
        try:
            ast = os.fstat(auth_fd)
            if not stat.S_ISDIR(ast.st_mode) or ast.st_uid not in (0, tor_uid):
                raise PermissionError("unexpected ownership on /var/lib/poc/health-client-auth")
            os.fchown(auth_fd, tor_uid, tor_gid)
            os.fchmod(auth_fd, 0o700)
            return auth_fd
        except BaseException:
            os.close(auth_fd)
            raise
    finally:
        os.close(var_fd)


def _atomic_write_in_dir_fd(dir_fd: int, leaf: str, data: bytes, mode: int, uid: int, gid: int) -> None:
    """Create, fchown/fchmod, fsync, and replace *leaf* strictly inside *dir_fd* without following symlinks (N-2b)."""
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


def _atomic_write_text(path: Path, data: str, mode: int = 0o644, uid: int = 0, gid: int = 0) -> None:
    _atomic_write_bytes(path, data.encode("utf-8"), mode=mode, uid=uid, gid=gid)


def _load_dropped() -> list[dict[str, object]]:
    p = Path("/var/lib/poc/dropped.json")
    if not p.is_file():
        return []
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("dropped.json must contain a JSON array")
    return [x for x in raw if isinstance(x, dict)]


def _is_container_mode() -> bool:
    """Detect container supervisord mode safely (C5-L3): never trust attacker-writable markers."""
    if Path("/etc/onionblog/systemd-mode").is_file():
        return False
    try:
        st = os.lstat("/run/ob/supervisor.sock")
    except OSError:
        return False
    return stat.S_ISSOCK(st.st_mode) and st.st_uid == 0


def _reload_tor() -> None:
    # Use SIGHUP (reload) rather than restart so the active admin-onion SSH circuit stays alive.
    if _is_container_mode():
        subprocess.run(
            ["supervisorctl", "-c", "/etc/poc/balancer/supervisord.conf", "signal", "HUP", "tor"],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=30,
        )
    else:
        subprocess.run(
            ["systemctl", "reload", "ob-tor.service"],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=30,
        )


def _cmd_status() -> int:
    out: dict[str, object] = {"reachable": True}
    out["master_key_loaded"] = Path("/run/ob/master.key").is_file()
    out["config_present"] = Path("/run/ob/config.yaml").is_file()

    fronts_path = Path("/var/lib/poc/fronts.json")
    try:
        out["fronts"] = json.loads(fronts_path.read_text(encoding="utf-8")) if fronts_path.is_file() else []
    except Exception:
        out["fronts"] = []

    try:
        out["dropped"] = _load_dropped()
    except Exception as exc:
        out["dropped"] = []
        out["dropped_error"] = str(exc)

    guard_log = Path("/run/ob/guard.log")
    if guard_log.is_file():
        lines = [ln for ln in guard_log.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        out["guard_log_tail"] = lines[-12:]
    else:
        out["guard_log_tail"] = []

    try:
        du = shutil.disk_usage("/run/ob")
        out["tmpfs_used_mb"] = round(du.used / (1024 * 1024), 1)
        out["tmpfs_total_mb"] = round(du.total / (1024 * 1024), 1)
    except OSError:
        pass

    svcs: dict[str, str] = {}
    if _is_container_mode():
        proc = subprocess.run(
            ["supervisorctl", "-c", "/etc/poc/balancer/supervisord.conf", "status"],
            capture_output=True, text=True, check=False,
        )
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                svcs[parts[0]] = parts[1]
    else:
        for unit in ("ob-tor", "ob-sshd", "ob-guard", "ob-vanguards", "onionbalance"):
            proc = subprocess.run(["systemctl", "is-active", f"{unit}.service"], capture_output=True, text=True, check=False)
            svcs[unit] = proc.stdout.strip() or "unknown"
    out["services"] = svcs
    print(json.dumps(out, sort_keys=True))
    return 0


def _cmd_push_master_key() -> int:
    data = sys.stdin.buffer.read(1024)
    valid_tor_raw = len(data) == 96 and data.startswith(_TOR_ED25519_SECRET_HEADER)
    valid_pem = False
    if not valid_tor_raw and 64 <= len(data) <= 512 and b"-----BEGIN PRIVATE KEY-----" in data:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import load_pem_private_key

            key = load_pem_private_key(data, password=None)
            valid_pem = isinstance(key, Ed25519PrivateKey)
        except Exception:
            valid_pem = False
    if not (valid_tor_raw or valid_pem):
        print("invalid Tor v3 ed25519 secret key payload", file=sys.stderr)
        return 2
    _atomic_write_bytes(Path("/run/ob/master.key"), data, mode=0o600)
    return 0


def _cmd_update_fronts() -> int:
    req = json.loads(sys.stdin.read(65536))
    fronts_in = req.get("fronts", [])
    clear_names = {str(n).strip() for n in req.get("clear_names", []) if _SAFE_NAME_RE.fullmatch(str(n).strip())}
    if not isinstance(fronts_in, list) or not fronts_in:
        print("fronts must be a non-empty list", file=sys.stderr)
        return 2

    clean_fronts: list[dict[str, str]] = []
    seen_names: set[str] = set()
    seen_instances: set[str] = set()
    seen_healths: set[str] = set()
    for entry in fronts_in:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", "")).strip()
        inst = str(entry.get("instance", "")).strip().lower()
        health = str(entry.get("health", "")).strip().lower()
        if not _SAFE_NAME_RE.fullmatch(name) or not _V3_ONION_RE.fullmatch(inst) or name in seen_names:
            print(f"invalid or duplicate front entry: {name!r}", file=sys.stderr)
            return 2
        if inst in seen_instances:
            print(f"duplicate instance onion across fronts: {inst!r}", file=sys.stderr)
            return 2
        if health:
            if not _V3_ONION_RE.fullmatch(health):
                print(f"invalid health onion for {name!r}", file=sys.stderr)
                return 2
            if health in seen_healths:
                print(f"duplicate health onion across fronts: {health!r}", file=sys.stderr)
                return 2
            seen_healths.add(health)
        seen_names.add(name)
        seen_instances.add(inst)
        clean_fronts.append({"name": name, "instance": inst, "health": health})

    # N2 / H4 / L-7: fail closed if dropped.json is corrupt; preserve drops unless rekeyed.
    try:
        dropped = _load_dropped()
    except Exception as exc:
        print(f"corrupt dropped.json (refusing to overwrite): {exc}", file=sys.stderr)
        return 2
    by_name = {f["name"]: f["instance"] for f in clean_fronts}
    new_dropped: list[dict[str, object]] = []
    for d in dropped:
        dname = str(d.get("name", "")).strip()
        dinst = str(d.get("instance", "")).strip().lower()
        if dname in clear_names and dname in by_name and by_name[dname] != dinst:
            continue
        new_dropped.append(d)

    still_dropped = {str(d.get("name", "")).strip() for d in new_dropped if d.get("name")}
    active_instances = [(f["name"], f["instance"]) for f in clean_fronts if f["name"] not in still_dropped]
    if not active_instances:
        print("refusing to render empty Onionbalance config (all fronts dropped)", file=sys.stderr)
        return 2

    rendered = render_ob_config("/run/ob/master.key", active_instances)
    _atomic_write_text(Path("/var/lib/poc/fronts.json"), json.dumps(clean_fronts, indent=2) + "\n", mode=0o644)
    _atomic_write_text(Path("/var/lib/poc/dropped.json"), json.dumps(new_dropped, indent=2) + "\n", mode=0o644)
    _atomic_write_text(Path("/run/ob/config.yaml"), rendered, mode=0o644)
    print(
        json.dumps(
            {
                "active": [n for n, _ in active_instances],
                "dropped_remaining": sorted(still_dropped),
            },
            sort_keys=True,
        )
    )
    return 0


def _cmd_ensure_config() -> int:
    """Always render /run/ob/config.yaml fresh from root-owned fronts.json/dropped.json (C5-M2)."""
    cfg_path = Path("/run/ob/config.yaml")
    fronts_path = Path("/var/lib/poc/fronts.json")
    if fronts_path.is_file():
        fronts = json.loads(fronts_path.read_text(encoding="utf-8"))
        try:
            dropped_list = _load_dropped()
        except Exception as exc:
            print(f"corrupt dropped.json: {exc}", file=sys.stderr)
            return 2
        dropped = {str(x.get("name", "")) for x in dropped_list if x.get("name")}
        insts = [
            (str(f["name"]), str(f["instance"]).lower())
            for f in fronts
            if isinstance(f, dict) and f.get("name") and f.get("instance") and str(f["name"]) not in dropped
        ]
        if insts:
            _atomic_write_text(cfg_path, render_ob_config("/run/ob/master.key", insts), mode=0o644)
    print("ok")
    return 0


def _cmd_reload_ob() -> int:
    if _is_container_mode():
        st = subprocess.run(
            ["supervisorctl", "-c", "/etc/poc/balancer/supervisord.conf", "status", "onionbalance"],
            capture_output=True, text=True, check=False,
        ).stdout
        action = "restart" if "RUNNING" in st else "start"
        subprocess.run(
            ["supervisorctl", "-c", "/etc/poc/balancer/supervisord.conf", action, "onionbalance"],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=30,
        )
        out = subprocess.run(
            ["supervisorctl", "-c", "/etc/poc/balancer/supervisord.conf", "status", "onionbalance"],
            capture_output=True, text=True, check=False,
        ).stdout.strip()
        print(out)
        return 0
    subprocess.run(["systemctl", "restart", "onionbalance.service"], check=True, timeout=30)
    out = subprocess.run(["systemctl", "is-active", "onionbalance.service"], capture_output=True, text=True, check=False).stdout.strip()
    print(out)
    return 0


def _cmd_gen_health_auth() -> int:
    from pocblog.clientauth import auth_file_line, auth_private_line, generate_keypair

    req = json.loads(sys.stdin.read(16384))
    if not isinstance(req, dict) or not req:
        print("expected non-empty {front: health_onion} JSON object", file=sys.stderr)
        return 2
    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid

    public_map: dict[str, str] = {}
    seen_honions: dict[str, str] = {}
    pending_writes: list[tuple[str, bytes]] = []
    for name, health_onion in sorted(req.items()):
        fname = str(name).strip()
        honion = str(health_onion).strip().lower()
        if not _SAFE_NAME_RE.fullmatch(fname) or not _V3_ONION_RE.fullmatch(honion):
            print(f"invalid front/health_onion: {fname!r}", file=sys.stderr)
            return 2
        if honion in seen_honions:
            print(
                f"duplicate health_onion {honion!r} reported by both {seen_honions[honion]!r} and {fname!r}",
                file=sys.stderr,
            )
            return 2
        seen_honions[honion] = fname
        pub_b32, priv_b32 = generate_keypair()
        priv_line = (auth_private_line(honion[:-6], priv_b32) + "\n").encode("utf-8")
        pending_writes.append((f"{fname}.auth_private", priv_line))
        public_map[fname] = auth_file_line(pub_b32)

    auth_fd = _open_health_auth_dir_fd(tor_uid, tor_gid)
    try:
        for leaf, priv_bytes in pending_writes:
            _atomic_write_in_dir_fd(auth_fd, leaf, priv_bytes, mode=0o600, uid=tor_uid, gid=tor_gid)
    finally:
        os.close(auth_fd)

    _reload_tor()
    print(json.dumps(public_map, sort_keys=True))
    return 0


def _cmd_rm_health_auth(fname: str) -> int:
    if not _SAFE_NAME_RE.fullmatch(fname):
        print("invalid front name", file=sys.stderr)
        return 2
    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid
    try:
        auth_fd = _open_health_auth_dir_fd(tor_uid, tor_gid)
    except OSError:
        return 0
    try:
        try:
            os.unlink(f"{fname}.auth_private", dir_fd=auth_fd)
        except FileNotFoundError:
            pass
    finally:
        os.close(auth_fd)
    _reload_tor()
    return 0


def _cmd_reboot() -> int:
    if _is_container_mode():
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
    if raw in {"get-boot-id", "cat /proc/sys/kernel/random/boot_id"}:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        if _is_container_mode():
            sup_pid = Path("/run/ob/supervisord.pid")
            try:
                st = os.lstat(sup_pid)
                if stat.S_ISREG(st.st_mode) and st.st_uid == 0:
                    boot_id = f"{boot_id}:{sup_pid.read_text(encoding='utf-8').strip()}:{st.st_ctime_ns}"
            except OSError:
                pass
        print(boot_id)
        return 0
    if raw == "push-master-key":
        return _cmd_push_master_key()
    if raw == "update-fronts":
        return _cmd_update_fronts()
    if raw == "ensure-config":
        return _cmd_ensure_config()
    if raw == "reload-ob":
        return _cmd_reload_ob()
    if raw == "gen-health-auth":
        return _cmd_gen_health_auth()
    if raw.startswith("rm-health-auth "):
        return _cmd_rm_health_auth(raw.split(None, 1)[1].strip())
    if raw == "reboot":
        return _cmd_reboot()
    if raw == "upgrade-tor":
        return _cmd_upgrade_tor()

    print("command denied by forced-command allowlist", file=sys.stderr)
    return 126


if __name__ == "__main__":
    raise SystemExit(main())
