#!/usr/bin/env python3
"""Front EndGame runtime helper: syncs allowed_hosts.txt and rotates challenge.lua on tmpfs."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, "/opt/pocblog")
from pocblog.safefs import read_onion_hostname_safe  # noqa: E402

RUN_ONION = Path("/run/onion")
ENDGAME_DIR = RUN_ONION / "endgame"
INSTANCE_HOSTNAME = RUN_ONION / "instance" / "hostname"
MASTER_ADDRESS = Path("/var/lib/poc/master_address")
ALLOWED_HOSTS_OUT = ENDGAME_DIR / "allowed_hosts.txt"
CHALLENGE_OUT = ENDGAME_DIR / "challenge.lua"
NGINX_PID = Path("/run/nginx/nginx.pid")
CAPTCHA_BIN = Path("/usr/local/bin/endgame-captcha")

ROTATE_INTERVAL_S = 300.0


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg: str) -> None:
    print(f"{utc_now()} {msg}", flush=True)


def atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_host(path: Path) -> str:
    # C6-M1: read Tor-owned hostname strictly without following symlinks and validate v3 onion format.
    return read_onion_hostname_safe(path, require_root_grandparent=(path == INSTANCE_HOSTNAME))


def sync_allowed_hosts(last_hosts: list[str] | None) -> list[str]:
    hosts: list[str] = []
    for p in (INSTANCE_HOSTNAME, MASTER_ADDRESS):
        h = read_host(p)
        if h and h not in hosts:
            hosts.append(h)
    if hosts != last_hosts:
        body = "".join(f"{h}\n" for h in hosts)
        atomic_write_text(ALLOWED_HOSTS_OUT, body, mode=0o644)
        log(f"updated allowed_hosts.txt: {hosts}")
    return hosts


def rotate_challenges(reload_nginx: bool = True) -> bool:
    if not CAPTCHA_BIN.is_file():
        log(f"captcha binary missing: {CAPTCHA_BIN}")
        return False
    ENDGAME_DIR.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix=".captcha-gen-", dir=str(ENDGAME_DIR)))
    try:
        res = subprocess.run(
            [str(CAPTCHA_BIN)],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        gen_file = work_dir / "challenge.lua"
        if res.returncode != 0 or not gen_file.is_file() or gen_file.stat().st_size == 0:
            log(f"captcha generation failed rc={res.returncode} err={(res.stderr or res.stdout).strip()}")
            return False
        os.chmod(gen_file, 0o644)
        os.replace(gen_file, CHALLENGE_OUT)
        log(f"rotated {CHALLENGE_OUT} ({CHALLENGE_OUT.stat().st_size} bytes)")
    except Exception as exc:
        log(f"captcha generation error: {exc}")
        return False
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    if reload_nginx and NGINX_PID.is_file():
        rel = subprocess.run(
            ["/usr/sbin/nginx", "-e", "/run/onion/nginx-error.log", "-c", "/etc/nginx/nginx.conf", "-s", "reload"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if rel.returncode != 0:
            log(f"nginx reload returned rc={rel.returncode}: {(rel.stderr or rel.stdout).strip()}")
    return True


MAX_LOG_BYTES = 4 * 1024 * 1024


def trim_tmpfs_logs() -> None:
    """Prevent tmpfs exhaustion by capping /run/onion/*.log files safely without following symlinks (N14 / L-5)."""
    import stat

    for p in RUN_ONION.glob("*.log"):
        fd: int | None = None
        try:
            flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(p), flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > MAX_LOG_BYTES:
                os.ftruncate(fd, 0)
        except OSError:
            continue
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def main() -> int:
    last_hosts: list[str] | None = None
    last_rotate = time.monotonic()

    if not CHALLENGE_OUT.is_file():
        rotate_challenges(reload_nginx=False)
        last_rotate = time.monotonic()

    while True:
        last_hosts = sync_allowed_hosts(last_hosts)
        trim_tmpfs_logs()
        now = time.monotonic()
        if (now - last_rotate) >= ROTATE_INTERVAL_S:
            rotate_challenges(reload_nginx=True)
            last_rotate = time.monotonic()
        # Poll rapidly until instance hostname appears right after boot, then relax to 5s.
        has_instance = bool(read_host(INSTANCE_HOSTNAME))
        time.sleep(5.0 if has_instance else 0.5)


if __name__ == "__main__":
    sys.exit(main())
