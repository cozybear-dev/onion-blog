#!/usr/bin/env python3
"""Front container entrypoint: prepares tmpfs, persistent dirs, SSH host key, ob_config, torrcs, and execs supervisord."""

from __future__ import annotations

import grp
import hashlib
import os
import pwd
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RUN_ONION = Path("/run/onion")
RUN_SSHD = Path("/run/sshd")
ENDGAME_DIR = RUN_ONION / "endgame"
ENDGAME_SECRETS = ENDGAME_DIR / "secrets.conf"
ENDGAME_ALLOWED_HOSTS = ENDGAME_DIR / "allowed_hosts.txt"
ENDGAME_CHALLENGE = ENDGAME_DIR / "challenge.lua"
CAPTCHA_BIN = Path("/usr/local/bin/endgame-captcha")
ENDGAME_CAP_LUA = Path("/etc/nginx/lua/cap.lua")
TEST_IMAGE_MARKER = Path("/etc/poc/TEST_IMAGE")
PERSIST = Path("/var/lib/poc")
INBOX_CHROOT = Path("/srv/inbox-chroot")
INBOX_UPLOAD = INBOX_CHROOT / "upload"

CONFIG_DIR = Path("/etc/poc/front")
TORRC_PUBLIC_TMPL = CONFIG_DIR / "torrc-public.tmpl"
TORRC_ADMIN_TMPL = CONFIG_DIR / "torrc-admin.tmpl"
SUPERVISORD_TMPL = CONFIG_DIR / "supervisord.conf"

TORRC_PUBLIC_OUT = RUN_ONION / "torrc-public"
TORRC_ADMIN_OUT = RUN_ONION / "torrc-admin"
SUPERVISORD_OUT = RUN_ONION / "supervisord.conf"

PERSIST_SSH_KEY = PERSIST / "ssh" / "ssh_host_ed25519_key"
PERSIST_SSH_PUB = PERSIST / "ssh" / "ssh_host_ed25519_key.pub"
LEGACY_SSH_KEY = PERSIST / "tor-admin" / "ssh_host_ed25519_key"
LEGACY_SSH_PUB = PERSIST / "tor-admin" / "ssh_host_ed25519_key.pub"
HEALTH_BALANCER_AUTH_PERSIST = PERSIST / "health-balancer.auth"

MASTER_ADDR_PATH = PERSIST / "master_address"
SITE_DIR = PERSIST / "site"


def env_flag(name: str, default: str = "1") -> bool:
    raw = os.environ.get(name, default).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def ensure_dir(path: Path, uid: int, gid: int, mode: int, *, recreate_if_bad: bool = False) -> None:
    """Create/open *path* strictly without following symlinks on any component (C5-M1 / C6-L2)."""
    import errno as _errno

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow
    parts = path.parts
    if not parts or parts[0] != "/":
        raise ValueError(f"ensure_dir requires an absolute path: {path}")
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for idx, part in enumerate(parts[1:]):
            is_last = idx == len(parts) - 2
            try:
                os.mkdir(part, mode if is_last else 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if is_last and recreate_if_bad and exc.errno in (_errno.ELOOP, _errno.ENOTDIR):
                    print(f"SECURITY WARNING: unlinking non-directory/symlink at {path}", file=sys.stderr)
                    os.unlink(part, dir_fd=cur_fd)
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
        os.fchown(cur_fd, uid, gid)
        os.fchmod(cur_fd, mode)
    finally:
        os.close(cur_fd)


def ensure_file(path: Path, uid: int, gid: int, mode: int, initial: str = "") -> None:
    if not path.exists():
        path.write_text(initial, encoding="utf-8")
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def chown_tree(
    root: Path,
    uid: int,
    gid: int,
    dir_mode: int,
    file_mode: int,
    *,
    skip_prefix: str | None = None,
) -> None:
    """Recursively chown/chmod *root* strictly via O_NOFOLLOW|O_NONBLOCK fds (C5-L2)."""
    import stat as _stat

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    rfd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY | nofollow)
    try:
        os.fchown(rfd, uid, gid)
        os.fchmod(rfd, dir_mode)
    finally:
        os.close(rfd)
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        try:
            dfd = os.open(dirpath, os.O_RDONLY | os.O_DIRECTORY | nofollow)
        except OSError:
            continue
        try:
            os.fchown(dfd, uid, gid)
            os.fchmod(dfd, dir_mode)
            for name in filenames:
                if skip_prefix and name.startswith(skip_prefix):
                    continue
                try:
                    ffd = os.open(name, os.O_RDONLY | nofollow | nonblock, dir_fd=dfd)
                except OSError:
                    continue
                try:
                    fst = os.fstat(ffd)
                    if _stat.S_ISREG(fst.st_mode) and fst.st_nlink == 1:
                        os.fchown(ffd, uid, gid)
                        os.fchmod(ffd, file_mode)
                finally:
                    os.close(ffd)
        finally:
            os.close(dfd)


def ensure_ssh_host_key() -> None:
    """Keep the onion sshd host key isolated inside root-owned /var/lib/poc/ssh/ (N15 / N-2)."""
    import stat as _stat

    ensure_dir(PERSIST / "ssh", 0, 0, 0o755)
    # Safe one-time migration from legacy path only if regular, non-symlink, and root-owned.
    if not PERSIST_SSH_KEY.exists() and LEGACY_SSH_KEY.exists():
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            lfd = os.open(str(LEGACY_SSH_KEY), os.O_RDONLY | nofollow)
            try:
                lst = os.fstat(lfd)
                if _stat.S_ISREG(lst.st_mode) and lst.st_uid == 0:
                    data = os.fdopen(lfd, "rb").read()
                    lfd = -1
                    fd_out = os.open(str(PERSIST_SSH_KEY), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
                    with os.fdopen(fd_out, "wb") as out_fh:
                        out_fh.write(data)
            finally:
                if lfd >= 0:
                    os.close(lfd)
            if LEGACY_SSH_PUB.exists() and not PERSIST_SSH_PUB.exists():
                pfd = os.open(str(LEGACY_SSH_PUB), os.O_RDONLY | nofollow)
                try:
                    pst = os.fstat(pfd)
                    if _stat.S_ISREG(pst.st_mode) and pst.st_uid == 0:
                        pdata = os.fdopen(pfd, "rb").read()
                        pfd = -1
                        fd_pout = os.open(str(PERSIST_SSH_PUB), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o644)
                        with os.fdopen(fd_pout, "wb") as out_fh:
                            out_fh.write(pdata)
                finally:
                    if pfd >= 0:
                        os.close(pfd)
        except OSError:
            pass
    if not PERSIST_SSH_KEY.exists():
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(PERSIST_SSH_KEY),
            ],
            check=True,
        )
    os.chown(PERSIST_SSH_KEY, 0, 0)
    os.chmod(PERSIST_SSH_KEY, 0o600)
    if PERSIST_SSH_PUB.exists():
        os.chown(PERSIST_SSH_PUB, 0, 0)
        os.chmod(PERSIST_SSH_PUB, 0o644)


def ensure_initial_site() -> None:
    ensure_dir(SITE_DIR, 0, 0, 0o755)
    ensure_dir(SITE_DIR / "releases", 0, 0, 0o755)
    ensure_dir(SITE_DIR / "staged", 0, 0, 0o755)

    current_link = SITE_DIR / "current"
    if not current_link.exists() and not current_link.is_symlink():
        rel0 = SITE_DIR / "releases" / "0"
        ensure_dir(rel0, 0, 0, 0o755)
        index_html = rel0 / "index.html"
        if not index_html.exists():
            index_html.write_text(
                "<!doctype html><html><head><title>Placeholder</title></head>"
                "<body><h1>Placeholder</h1></body></html>\n",
                encoding="utf-8",
            )
            os.chmod(index_html, 0o644)
        os.symlink("releases/0", current_link)


def tor_has_pow_module() -> bool:
    try:
        proc = subprocess.run(
            ["tor", "--list-modules"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return False
    for line in proc.stdout.splitlines():
        if line.strip().lower() == "pow: yes":
            return True
    return False


def read_master_address() -> str:
    if not MASTER_ADDR_PATH.is_file():
        return ""
    return MASTER_ADDR_PATH.read_text(encoding="utf-8").strip().lower()


def setup_endgame_runtime(master_addr: str) -> None:
    """Generate fresh per-boot EndGame secrets and initial captcha challenges on tmpfs."""
    if ENDGAME_DIR.exists():
        shutil.rmtree(ENDGAME_DIR)
    ensure_dir(ENDGAME_DIR, 0, 0, 0o755)

    # Per-boot KEY (64 hex chars) and 8-byte ASCII SALT (required by resty.aes),
    # plus pre-derived MASTER_KEY (PBKDF2-SHA256, 2,000,000 iterations).
    key_hex = secrets.token_hex(32)
    salt_str = secrets.token_hex(4)
    master_key_hex = hashlib.pbkdf2_hmac(
        "sha256",
        key_hex.encode("ascii"),
        salt_str.encode("ascii"),
        2_000_000,
        dklen=32,
    ).hex()

    fd, tmp_sec = tempfile.mkstemp(prefix=".secrets.", dir=str(ENDGAME_DIR))
    try:
        os.fchmod(fd, 0o600)
        os.fchown(fd, 0, 0)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"KEY={key_hex}\nSALT={salt_str}\nMASTER_KEY={master_key_hex}\n")
            fh.flush()
        os.replace(tmp_sec, ENDGAME_SECRETS)
    except Exception:
        try:
            os.unlink(tmp_sec)
        except OSError:
            pass
        raise

    # Seed allowed_hosts.txt on tmpfs (endgame_helper.py updates it once instance hostname appears).
    hosts_body = f"{master_addr}\n" if master_addr.endswith(".onion") else ""
    ENDGAME_ALLOWED_HOSTS.write_text(hosts_body, encoding="utf-8")
    os.chown(ENDGAME_ALLOWED_HOSTS, 0, 0)
    os.chmod(ENDGAME_ALLOWED_HOSTS, 0o644)

    # Generate initial captcha challenges atomically into tmpfs before nginx starts.
    if not CAPTCHA_BIN.is_file():
        raise RuntimeError(f"missing captcha generator binary: {CAPTCHA_BIN}")
    work_dir = Path(tempfile.mkdtemp(prefix=".captcha-init-", dir=str(ENDGAME_DIR)))
    try:
        subprocess.run([str(CAPTCHA_BIN)], cwd=str(work_dir), check=True, timeout=120)
        gen_file = work_dir / "challenge.lua"
        if not gen_file.is_file() or gen_file.stat().st_size == 0:
            raise RuntimeError("endgame-captcha did not produce challenge.lua")
        os.chown(gen_file, 0, 0)
        os.chmod(gen_file, 0o644)
        os.replace(gen_file, ENDGAME_CHALLENGE)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def main() -> None:
    is_test_image = TEST_IMAGE_MARKER.exists()
    endgame_filter_on = env_flag("ENDGAME_FILTER", "on")
    if not endgame_filter_on and not is_test_image:
        print("ENDGAME_FILTER=off refused in front image", file=sys.stderr, flush=True)
        sys.exit(1)

    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid
    www_uid = pwd.getpwnam("www-data").pw_uid
    www_gid = grp.getgrnam("www-data").gr_gid
    inbox_uid = pwd.getpwnam("inbox").pw_uid
    inbox_gid = grp.getgrnam("inbox").gr_gid

    # Tmpfs root (root-only 0755) and dedicated debian-tor authcookie dir (C5-M2 / C5-L3 / C5-I5).
    ensure_dir(RUN_ONION, 0, 0, 0o755)
    ensure_dir(RUN_ONION / "tor-auth", tor_uid, tor_gid, 0o700)
    ensure_dir(RUN_SSHD, 0, 0, 0o755)
    ensure_dir(Path("/run/nginx"), 0, 0, 0o755)

    # Ensure fresh ephemeral instance & health onion directories on every boot (H1).
    instance_dir = RUN_ONION / "instance"
    if instance_dir.exists():
        shutil.rmtree(instance_dir)
    ensure_dir(instance_dir, tor_uid, tor_gid, 0o700)
    health_dir = RUN_ONION / "health-onion"
    if health_dir.exists():
        shutil.rmtree(health_dir)
    ensure_dir(health_dir, tor_uid, tor_gid, 0o700)
    ensure_dir(health_dir / "authorized_clients", tor_uid, tor_gid, 0o700)
    if HEALTH_BALANCER_AUTH_PERSIST.is_file():
        dst_auth = health_dir / "authorized_clients" / "balancer.auth"
        shutil.copyfile(HEALTH_BALANCER_AUTH_PERSIST, dst_auth)
        os.chown(dst_auth, tor_uid, tor_gid)
        os.chmod(dst_auth, 0o600)
    ensure_dir(RUN_ONION / "tor-public", tor_uid, tor_gid, 0o700)

    # Nginx tmpfs temp directories.
    nginx_tmp = RUN_ONION / "nginx-tmp"
    ensure_dir(nginx_tmp, www_uid, www_gid, 0o700)
    for sub in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
        ensure_dir(nginx_tmp / sub, www_uid, www_gid, 0o700)

    # Pre-create tmpfs log files so nothing ever writes to /var/log.
    ensure_file(RUN_ONION / "tor-public.log", tor_uid, tor_gid, 0o640)
    ensure_file(RUN_ONION / "tor-admin.log", tor_uid, tor_gid, 0o640)
    ensure_file(RUN_ONION / "nginx-error.log", 0, 0, 0o644)
    ensure_file(RUN_ONION / "vanguards.log", 0, 0, 0o640)
    ensure_file(RUN_ONION / "selfcheck.log", 0, 0, 0o640)
    ensure_file(RUN_ONION / "activate.log", 0, 0, 0o640)
    ensure_file(RUN_ONION / "endgame-helper.log", 0, 0, 0o640)
    ensure_file(RUN_ONION / "tor-close-proxy.log", 0, 0, 0o640)

    # Persistent directories (no health-onion private key on disk — ephemeral in /run/onion/health-onion).
    ensure_dir(PERSIST, 0, 0, 0o755)
    ensure_dir(PERSIST / "tor-admin", tor_uid, tor_gid, 0o700)
    ensure_dir(PERSIST / "admin-onion", tor_uid, tor_gid, 0o700)
    ensure_dir(PERSIST / "admin-onion" / "authorized_clients", tor_uid, tor_gid, 0o700, recreate_if_bad=True)
    ensure_dir(PERSIST / "ssh", 0, 0, 0o755)

    # Ensure tor-owned trees remain readable by debian-tor after provisioning.
    chown_tree(PERSIST / "tor-admin", tor_uid, tor_gid, 0o700, 0o600, skip_prefix="ssh_host_")
    chown_tree(PERSIST / "admin-onion", tor_uid, tor_gid, 0o700, 0o600)

    # Persist / restore per-front SSH host key (inside tor-admin allowlist for s4_seizure).
    ensure_ssh_host_key()

    # SFTP inbox chroot permissions (ChrootDirectory must be root:root 0755).
    ensure_dir(INBOX_CHROOT, 0, 0, 0o755)
    ensure_dir(INBOX_UPLOAD, inbox_uid, inbox_gid, 0o755)

    # Static site root and placeholder release 0.
    ensure_initial_site()

    # Onionbalance instance config (if master_address is provisioned).
    master_addr = read_master_address()
    if master_addr:
        ob_config = instance_dir / "ob_config"
        ob_config.write_text(f"MasterOnionAddress {master_addr}\n", encoding="utf-8")
        os.chown(ob_config, tor_uid, tor_gid)
        os.chmod(ob_config, 0o600)
        ob_instance_line = "HiddenServiceOnionbalanceInstance 1"
    else:
        ob_instance_line = "# HiddenServiceOnionbalanceInstance disabled (no /var/lib/poc/master_address)"

    # Defense toggles from environment.
    intro_dos_on = env_flag("INTRO_DOS", "1")
    pow_queue_on = env_flag("POW_QUEUE", "0")
    vanguards_on = env_flag("VANGUARDS", "1")

    if intro_dos_on:
        intro_dos_block = "\n".join(
            [
                "HiddenServiceEnableIntroDoSDefense 1",
                "HiddenServiceEnableIntroDoSRatePerSec 30",
                "HiddenServiceEnableIntroDoSBurstPerSec 120",
            ]
        )
    else:
        intro_dos_block = "# INTRO_DOS=0"

    if pow_queue_on:
        if tor_has_pow_module():
            pow_queue_block = "\n".join(
                [
                    "HiddenServicePoWDefensesEnabled 1",
                    "HiddenServicePoWQueueRate 250",
                    "HiddenServicePoWQueueBurst 2500",
                ]
            )
        else:
            print(
                "WARNING: POW_QUEUE=1 requested, but tor --list-modules lacks 'pow: yes'; skipping PoW config",
                file=sys.stderr,
                flush=True,
            )
            pow_queue_block = "# POW_QUEUE=1 ignored (tor built without pow module)"
    else:
        pow_queue_block = "# POW_QUEUE=0"

    vanguards_line = "VanguardsLiteEnabled 1" if vanguards_on else "# VANGUARDS=0"

    # Render torrc-public and torrc-admin into tmpfs.
    torrc_public = TORRC_PUBLIC_TMPL.read_text(encoding="utf-8")
    torrc_public = (
        torrc_public.replace("__VANGUARDS_LINE__", vanguards_line)
        .replace("__OB_INSTANCE_LINE__", ob_instance_line)
        .replace("__INTRO_DOS_BLOCK__", intro_dos_block)
        .replace("__POW_QUEUE_BLOCK__", pow_queue_block)
    )
    TORRC_PUBLIC_OUT.write_text(torrc_public, encoding="utf-8")
    os.chown(TORRC_PUBLIC_OUT, 0, tor_gid)
    os.chmod(TORRC_PUBLIC_OUT, 0o640)

    torrc_admin = TORRC_ADMIN_TMPL.read_text(encoding="utf-8")
    TORRC_ADMIN_OUT.write_text(torrc_admin, encoding="utf-8")
    os.chown(TORRC_ADMIN_OUT, 0, tor_gid)
    os.chmod(TORRC_ADMIN_OUT, 0o640)

    # Set up EndGame per-boot secrets and initial challenges on tmpfs when active.
    endgame_active = (not is_test_image) and ENDGAME_CAP_LUA.is_file()
    if endgame_active:
        setup_endgame_runtime(master_addr)

    # Render supervisord.conf into tmpfs with VANGUARDS and EndGame helper autostart settings.
    sup_text = (
        SUPERVISORD_TMPL.read_text(encoding="utf-8")
        .replace("__VANGUARDS_AUTOSTART__", "true" if vanguards_on else "false")
        .replace("__ENDGAME_AUTOSTART__", "true" if endgame_active else "false")
    )
    SUPERVISORD_OUT.write_text(sup_text, encoding="utf-8")
    os.chown(SUPERVISORD_OUT, 0, 0)
    os.chmod(SUPERVISORD_OUT, 0o644)

    os.execvp("supervisord", ["supervisord", "-n", "-c", str(SUPERVISORD_OUT)])


if __name__ == "__main__":
    main()
