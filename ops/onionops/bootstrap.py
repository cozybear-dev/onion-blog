"""Production Debian 13 VPS bootstrap & hardening kit generator.

Packages an auditable, idempotent, self-contained tarball (`front-bootstrap.tar.gz` or
`balancer-bootstrap.tar.gz`) + `SHA256SUMS` that automates all manual server hardening
and service bring-up steps from docs/superpowers/plans/2026-12-02-onion-blog-production.md
(§3 Base OS Hardening, §4 Production Deltas, §5.3 VPS Bootstrap).

Security invariants enforced at bundle-generation time:
- Zero PoC keys, addresses, credentials, posts, or themes are ever included.
- All PoC testnet directives (`%include /etc/poc/tornet/client.conf`, `--is-testnet`) are removed.
- Production deltas are baked in: vanguards L3=8, SLOT_SECONDS=86400, no TEST_IMAGE bypass.
- EndGame `cap.lua` uses OpenSSL CSPRNG (`random.bytes(32)` with fail-closed return check)
  and is verified before packaging.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from onionops.transport import POC_DIR

FORBIDDEN_BUNDLE_PATTERNS = (
    re.compile(r"\.key$", re.IGNORECASE),
    re.compile(r"\.gpg$", re.IGNORECASE),
    re.compile(r"\.asc$", re.IGNORECASE),
    re.compile(r"\.auth(_private)?$", re.IGNORECASE),
    re.compile(r"master_address$", re.IGNORECASE),
    re.compile(r"known_hosts$", re.IGNORECASE),
    re.compile(r"inventory\.json$", re.IGNORECASE),
    re.compile(r"hs_ed25519_secret_key$", re.IGNORECASE),
    re.compile(r"TEST_IMAGE$", re.IGNORECASE),
)

_NFTABLES_STRICT = """#!/usr/sbin/nft -f
# Zero-inbound + strict outbound firewall for Onion Blog node (Design §6.1 / Audit H8 + N7 + N8).
# Outbound clearnet is allowed ONLY for user debian-tor and NTP/NTS strictly for user _chrony.
flush ruleset

table inet onionblog {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
        ct state invalid drop
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy drop;
        # N7: loopback Tor APT SOCKS port 9055 is restricted strictly to _apt & root.
        oifname "lo" tcp dport 9055 meta skuid != { "_apt", "root" } drop
        oifname "lo" accept
        ct state established,related accept
        meta skuid "debian-tor" accept
        # N8 / L-C: NTP/NTS outbound restricted strictly to chrony daemon user (_chrony).
        # ZERO outbound DNS (port 53) is permitted after lockdown; NTS hostnames are pinned in /etc/hosts.
        meta skuid "_chrony" udp dport 123 accept
        meta skuid "_chrony" tcp dport 4460 accept
    }
}
"""

_NFTABLES_BOOTSTRAP_TEMPLATE = """#!/usr/sbin/nft -f
# Temporary bootstrap firewall keeping SSH open ONLY during initial enrollment.
# Replaced by strict zero-inbound/strict-outbound nftables.conf when lockdown.sh runs.
flush ruleset

table inet onionblog {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
        ct state invalid drop
        tcp dport __SSH_PORT__ ct state new accept
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
"""

_JOURNALD_VOLATILE = """[Journal]
Storage=volatile
RuntimeMaxUse=64M
ForwardToSyslog=no
ForwardToWall=no
"""

_LIMITS_PROD = """# Onion Blog production limits (core dumps disabled, high fd limits)
*                soft    core            0
*                hard    core            0
root             soft    core            0
root             hard    core            0
root             soft    nofile          8192
root             hard    nofile          1048576
debian-tor       soft    nofile          65536
debian-tor       hard    nofile          1048576
www-data         soft    nofile          65536
www-data         hard    nofile          1048576
"""

_FRONT_ENV_DEFAULT = """# Production Tor-layer defense toggles (see Design §6.3, Prod §4, Audit M7)
# POW_QUEUE defaults to 0 until flood testing (s3) confirms a measurable gain behind Onionbalance.
INTRO_DOS=1
POW_QUEUE=0
VANGUARDS=1
ENDGAME_FILTER=on
SLOT_SECONDS=86400
"""

_VANGUARDS_PROD_CONF = """[Global]
control_ip = 127.0.0.1
control_port = 9051
# M2: persist vanguards state on disk so guards are not churned across reboots.
state_file = /var/lib/poc/vanguards.state
logfile = /run/onion/vanguards.log

[Vanguards]
# Public Tor network defaults (Prod §4); bandguards stays enabled with narrow HSSR_JOINED patch (N11).
num_layer2_guards = 4
num_layer3_guards = 8
"""

_BALANCER_VANGUARDS_CONF = """[Global]
control_ip = 127.0.0.1
control_port = 9051
state_file = /var/lib/poc/vanguards.state
logfile = /run/ob/vanguards.log

[Vanguards]
# M3: run full vanguards on balancer too (highest-value host); bandguards enabled with narrow patch (N11).
num_layer2_guards = 4
num_layer3_guards = 8
"""

_FRONT_TORRC_PUBLIC_PROD = """# Production public instance Tor config (public Tor network)
User debian-tor
# M2: persist guard state on disk; ONLY HiddenServiceDir lives on tmpfs.
DataDirectory /var/lib/poc/tor-public
Log notice file /run/onion/tor-public.log
AvoidDiskWrites 1

SocksPort 0
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFile /run/onion/tor-auth/tor-public.authcookie
# H7 / N13: never group-readable by www-data; EndGame uses scoped tor-close-proxy socket.
CookieAuthFileGroupReadable 0

__VANGUARDS_LINE__

HiddenServiceDir /run/onion/instance
HiddenServicePort 80 127.0.0.1:8080
HiddenServiceExportCircuitID haproxy
__OB_INSTANCE_LINE__
HiddenServiceNumIntroductionPoints 3
HiddenServiceMaxStreams 10
HiddenServiceMaxStreamsCloseCircuit 1
__INTRO_DOS_BLOCK__
__POW_QUEUE_BLOCK__
"""

_FRONT_TORRC_ADMIN_PROD = """# Production admin + health Tor config (isolated process)
User debian-tor
DataDirectory /var/lib/poc/tor-admin
Log notice file /run/onion/tor-admin.log

# N7: loopback SOCKS port restricted to _apt by nftables for apt-transport-tor updates.
SocksPort 127.0.0.1:9055
ControlPort 127.0.0.1:9152
CookieAuthentication 1
CookieAuthFile /run/onion/tor-auth/tor-admin.authcookie
# H7: admin Tor cookie readable by root/debian-tor owner ONLY (NOT group www-data).
CookieAuthFileGroupReadable 0

HiddenServiceDir /var/lib/poc/admin-onion
HiddenServicePort 22 127.0.0.1:22

# H1: ephemeral per-boot health onion key on tmpfs (never stored on disk).
HiddenServiceDir /run/onion/health-onion
HiddenServicePort 80 127.0.0.1:8081
"""

_BALANCER_TORRC_PROD = """# Production balancer Tor config (public Tor network, no public onion)
User debian-tor
DataDirectory /var/lib/poc/tor-data
Log notice file /run/ob/tor.log

SocksPort 127.0.0.1:9050
# N7: dedicated loopback SOCKS port restricted to _apt by nftables for apt-transport-tor.
SocksPort 127.0.0.1:9055
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFile /run/ob/tor-auth/tor.control.authcookie
CookieAuthFileGroupReadable 0

ClientOnionAuthDir /var/lib/poc/health-client-auth

HiddenServiceDir /var/lib/poc/admin-onion
HiddenServicePort 22 127.0.0.1:22
"""

_FRONT_PREPARE_PY = r'''#!/usr/bin/env python3
"""Boot-time tmpfs, EndGame runtime secrets, and torrc preparation for a production Front."""

from __future__ import annotations

import grp
import hashlib
import os
import pwd
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

RUN_ONION = Path("/run/onion")
ENDGAME_DIR = RUN_ONION / "endgame"
ENDGAME_SECRETS = ENDGAME_DIR / "secrets.conf"
ENDGAME_ALLOWED_HOSTS = ENDGAME_DIR / "allowed_hosts.txt"
ENDGAME_CHALLENGE = ENDGAME_DIR / "challenge.lua"
CAPTCHA_BIN = Path("/usr/local/bin/endgame-captcha")
PERSIST = Path("/var/lib/poc")
INBOX_CHROOT = Path("/srv/inbox-chroot")
INBOX_UPLOAD = INBOX_CHROOT / "upload"
CONFIG_DIR = Path("/etc/onionblog/front")
MASTER_ADDR_PATH = PERSIST / "master_address"
SITE_DIR = PERSIST / "site"
PERSIST_SSH_KEY = PERSIST / "ssh" / "ssh_host_ed25519_key"
PERSIST_SSH_PUB = PERSIST / "ssh" / "ssh_host_ed25519_key.pub"
LEGACY_SSH_KEY = PERSIST / "tor-admin" / "ssh_host_ed25519_key"
LEGACY_SSH_PUB = PERSIST / "tor-admin" / "ssh_host_ed25519_key.pub"


def env_flag(name: str, default: str = "1") -> bool:
    return os.environ.get(name, default).strip().lower() in {"1", "true", "yes", "on"}


def ensure_dir(path: Path, uid: int, gid: int, mode: int, *, recreate_if_bad: bool = False) -> None:
    """Create/open *path* strictly without following symlinks on any component (C5-M1 / C6-L2)."""
    import errno as _errno
    import sys as _sys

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
                    print(f"SECURITY WARNING: unlinking non-directory/symlink at {path}", file=_sys.stderr)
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


def chown_tree(root: Path, uid: int, gid: int, dir_mode: int, file_mode: int, skip_prefix: str | None = None) -> None:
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


def tor_has_pow() -> bool:
    try:
        proc = subprocess.run(["tor", "--list-modules"], capture_output=True, text=True, timeout=15, check=False)
    except (subprocess.SubprocessError, OSError):
        return False
    return any(ln.strip().lower() == "pow: yes" for ln in proc.stdout.splitlines())


def ensure_ssh_host_key() -> None:
    """Keep onion sshd host key isolated inside root-owned /var/lib/poc/ssh/ (N15 / N-2)."""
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
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(PERSIST_SSH_KEY)], check=True)
    os.chown(PERSIST_SSH_KEY, 0, 0)
    os.chmod(PERSIST_SSH_KEY, 0o600)
    if PERSIST_SSH_PUB.exists():
        os.chown(PERSIST_SSH_PUB, 0, 0)
        os.chmod(PERSIST_SSH_PUB, 0o644)


def setup_endgame_runtime(master_addr: str) -> None:
    if ENDGAME_DIR.exists():
        shutil.rmtree(ENDGAME_DIR)
    ensure_dir(ENDGAME_DIR, 0, 0, 0o755)
    key_hex = secrets.token_hex(32)
    salt_str = secrets.token_hex(4)
    master_key_hex = hashlib.pbkdf2_hmac(
        "sha256", key_hex.encode("ascii"), salt_str.encode("ascii"), 2_000_000, dklen=32
    ).hex()
    fd, tmp_sec = tempfile.mkstemp(prefix=".secrets.", dir=str(ENDGAME_DIR))
    try:
        os.fchmod(fd, 0o600)
        os.fchown(fd, 0, 0)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"KEY={key_hex}\nSALT={salt_str}\nMASTER_KEY={master_key_hex}\n")
        os.replace(tmp_sec, ENDGAME_SECRETS)
    except BaseException:
        if os.path.exists(tmp_sec):
            os.unlink(tmp_sec)
        raise

    hosts_body = f"{master_addr}\n" if master_addr.endswith(".onion") else ""
    ENDGAME_ALLOWED_HOSTS.write_text(hosts_body, encoding="utf-8")
    os.chmod(ENDGAME_ALLOWED_HOSTS, 0o644)

    if not CAPTCHA_BIN.is_file():
        raise RuntimeError(f"missing compiled captcha binary: {CAPTCHA_BIN}")
    work_dir = Path(tempfile.mkdtemp(prefix=".captcha-init-", dir=str(ENDGAME_DIR)))
    try:
        subprocess.run([str(CAPTCHA_BIN)], cwd=str(work_dir), check=True, timeout=90)
        gen = work_dir / "challenge.lua"
        if not gen.is_file() or gen.stat().st_size == 0:
            raise RuntimeError("endgame-captcha did not generate challenge.lua")
        os.chmod(gen, 0o644)
        os.replace(gen, ENDGAME_CHALLENGE)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def _load_front_env_into_environ() -> None:
    env_file = Path("/etc/onionblog/front.env")
    if not env_file.is_file():
        return
    for raw in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ[k.strip()] = v.strip()


def _atomic_write_run_file(leaf: str, content: str, tor_gid: int, mode: int = 0o640) -> None:
    """Atomically write *leaf* inside sticky root-owned /run/onion without following symlinks (N-2c)."""
    import stat as _stat

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    run_fd = os.open(str(RUN_ONION), dir_flags)
    try:
        rst = os.fstat(run_fd)
        if not _stat.S_ISDIR(rst.st_mode) or rst.st_uid != 0:
            raise PermissionError(f"{RUN_ONION} must be a root-owned directory")
        tmp_leaf = f".{leaf}.{secrets.token_hex(8)}"
        file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tfd = os.open(tmp_leaf, file_flags, mode, dir_fd=run_fd)
        fd_owned = True
        try:
            os.fchown(tfd, 0, tor_gid)
            os.fchmod(tfd, mode)
            with os.fdopen(tfd, "w", encoding="utf-8") as fh:
                fd_owned = False
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_leaf, leaf, src_dir_fd=run_fd, dst_dir_fd=run_fd)
        except BaseException:
            if fd_owned:
                try:
                    os.close(tfd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_leaf, dir_fd=run_fd)
            except OSError:
                pass
            raise
    finally:
        os.close(run_fd)


def _render_torrc_public(tor_gid: int, ob_line: str) -> None:
    intro_block = (
        "HiddenServiceEnableIntroDoSDefense 1\n"
        "HiddenServiceEnableIntroDoSRatePerSec 30\n"
        "HiddenServiceEnableIntroDoSBurstPerSec 120"
        if env_flag("INTRO_DOS", "1")
        else "# INTRO_DOS=0"
    )
    pow_block = (
        "HiddenServicePoWDefensesEnabled 1\n"
        "HiddenServicePoWQueueRate 250\n"
        "HiddenServicePoWQueueBurst 2500"
        if env_flag("POW_QUEUE", "0") and tor_has_pow()
        else "# POW_QUEUE disabled or unsupported"
    )
    vg_line = "VanguardsLiteEnabled 1" if env_flag("VANGUARDS", "1") else "# VANGUARDS=0"

    torrc_pub = (
        (CONFIG_DIR / "torrc-public.tmpl")
        .read_text(encoding="utf-8")
        .replace("__VANGUARDS_LINE__", vg_line)
        .replace("__OB_INSTANCE_LINE__", ob_line)
        .replace("__INTRO_DOS_BLOCK__", intro_block)
        .replace("__POW_QUEUE_BLOCK__", pow_block)
    )
    _atomic_write_run_file("torrc-public", torrc_pub, tor_gid, mode=0o640)


def main() -> None:
    import sys

    render_only = "--render-only" in sys.argv[1:]
    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid

    if render_only:
        # H-A: re-render /run/onion/torrc-public in-place from /etc/onionblog/front.env
        # WITHOUT wiping /run/onion/instance, /run/onion/health-onion, or EndGame secrets!
        _load_front_env_into_environ()
        master_addr = MASTER_ADDR_PATH.read_text(encoding="utf-8").strip().lower() if MASTER_ADDR_PATH.is_file() else ""
        ob_line = (
            "HiddenServiceOnionbalanceInstance 1"
            if master_addr and (RUN_ONION / "instance" / "ob_config").is_file()
            else "# HiddenServiceOnionbalanceInstance disabled until master_address is provisioned"
        )
        _render_torrc_public(tor_gid, ob_line)
        return

    www_uid = pwd.getpwnam("www-data").pw_uid
    www_gid = grp.getgrnam("www-data").gr_gid
    inbox_uid = pwd.getpwnam("inbox").pw_uid
    inbox_gid = grp.getgrnam("inbox").gr_gid

    # C5-M2 / C5-L3 / C5-I5: root-only /run/onion (0755 root:root); Tor auth cookies live in tor-auth/.
    ensure_dir(RUN_ONION, 0, 0, 0o755)
    ensure_dir(RUN_ONION / "tor-auth", tor_uid, tor_gid, 0o700)
    ensure_dir(Path("/run/sshd"), 0, 0, 0o755)
    ensure_dir(Path("/run/nginx"), 0, 0, 0o755)

    inst = RUN_ONION / "instance"
    if inst.exists():
        shutil.rmtree(inst)
    ensure_dir(inst, tor_uid, tor_gid, 0o700)
    health_dir = RUN_ONION / "health-onion"
    if health_dir.exists():
        shutil.rmtree(health_dir)
    ensure_dir(health_dir, tor_uid, tor_gid, 0o700)
    ensure_dir(health_dir / "authorized_clients", tor_uid, tor_gid, 0o700)
    bal_auth_persist = PERSIST / "health-balancer.auth"
    if bal_auth_persist.is_file():
        dst = health_dir / "authorized_clients" / "balancer.auth"
        shutil.copyfile(bal_auth_persist, dst)
        os.chown(dst, tor_uid, tor_gid)
        os.chmod(dst, 0o600)
    ensure_dir(RUN_ONION / "tor-public", tor_uid, tor_gid, 0o700)

    nginx_tmp = RUN_ONION / "nginx-tmp"
    ensure_dir(nginx_tmp, www_uid, www_gid, 0o700)
    for sub in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
        ensure_dir(nginx_tmp / sub, www_uid, www_gid, 0o700)

    for fn, uid, gid, mode in (
        ("tor-public.log", tor_uid, tor_gid, 0o640),
        ("tor-admin.log", tor_uid, tor_gid, 0o640),
        ("nginx-error.log", 0, 0, 0o644),
        ("vanguards.log", 0, 0, 0o640),
        ("selfcheck.log", 0, 0, 0o640),
        ("activate.log", 0, 0, 0o640),
        ("endgame-helper.log", 0, 0, 0o640),
        ("tor-close-proxy.log", 0, 0, 0o640),
    ):
        ensure_file(RUN_ONION / fn, uid, gid, mode)

    # C6-L2: write torrc-admin early so admin Tor/SSH always remain bootable even if a persistent dir is tampered.
    _atomic_write_run_file(
        "torrc-admin",
        (CONFIG_DIR / "torrc-admin.tmpl").read_text(encoding="utf-8"),
        tor_gid,
        mode=0o640,
    )

    ensure_dir(PERSIST, 0, 0, 0o755)
    for d in ("tor-public", "tor-admin", "admin-onion"):
        ensure_dir(PERSIST / d, tor_uid, tor_gid, 0o700)
    ensure_dir(PERSIST / "admin-onion/authorized_clients", tor_uid, tor_gid, 0o700, recreate_if_bad=True)
    ensure_dir(PERSIST / "ssh", 0, 0, 0o755)
    chown_tree(PERSIST / "tor-public", tor_uid, tor_gid, 0o700, 0o600)
    chown_tree(PERSIST / "tor-admin", tor_uid, tor_gid, 0o700, 0o600, skip_prefix="ssh_host_")
    chown_tree(PERSIST / "admin-onion", tor_uid, tor_gid, 0o700, 0o600)
    ensure_ssh_host_key()

    ensure_dir(INBOX_CHROOT, 0, 0, 0o755)
    ensure_dir(INBOX_UPLOAD, inbox_uid, inbox_gid, 0o755)

    ensure_dir(SITE_DIR / "releases", 0, 0, 0o755)
    ensure_dir(SITE_DIR / "staged", 0, 0, 0o755)
    cur = SITE_DIR / "current"
    if not cur.exists() and not cur.is_symlink():
        rel0 = SITE_DIR / "releases" / "0"
        ensure_dir(rel0, 0, 0, 0o755)
        idx = rel0 / "index.html"
        if not idx.exists():
            idx.write_text("<!doctype html><html><head><title>Initializing</title></head><body><h1>Initializing</h1></body></html>\n", encoding="utf-8")
            os.chmod(idx, 0o644)
        os.symlink("releases/0", cur)

    master_addr = MASTER_ADDR_PATH.read_text(encoding="utf-8").strip().lower() if MASTER_ADDR_PATH.is_file() else ""
    if master_addr:
        ob_cfg = inst / "ob_config"
        ob_cfg.write_text(f"MasterOnionAddress {master_addr}\n", encoding="utf-8")
        os.chown(ob_cfg, tor_uid, tor_gid)
        os.chmod(ob_cfg, 0o600)
        ob_line = "HiddenServiceOnionbalanceInstance 1"
    else:
        ob_line = "# HiddenServiceOnionbalanceInstance disabled until master_address is provisioned"

    _render_torrc_public(tor_gid, ob_line)

    setup_endgame_runtime(master_addr)


if __name__ == "__main__":
    main()
'''

_BALANCER_PREPARE_PY = r'''#!/usr/bin/env python3
"""Boot-time tmpfs, persistent directories, SSH host key, and torrc prep for a production Balancer."""

from __future__ import annotations

import grp
import os
import pwd
import shutil
import subprocess
from pathlib import Path

RUN_OB = Path("/run/ob")
PERSIST = Path("/var/lib/poc")
CONFIG_DIR = Path("/etc/onionblog/balancer")
PERSIST_SSH_KEY = PERSIST / "ssh" / "ssh_host_ed25519_key"
PERSIST_SSH_PUB = PERSIST / "ssh" / "ssh_host_ed25519_key.pub"


def ensure_dir(path: Path, uid: int, gid: int, mode: int, *, recreate_if_bad: bool = False) -> None:
    """Create/open *path* strictly without following symlinks on any component (C5-M1 / C6-L2)."""
    import errno as _errno
    import sys as _sys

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
                    print(f"SECURITY WARNING: unlinking non-directory/symlink at {path}", file=_sys.stderr)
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


def chown_tree(root: Path, uid: int, gid: int, dir_mode: int, file_mode: int) -> None:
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
    """Keep onion sshd host key isolated inside root-owned /var/lib/poc/ssh/ (N15 / N-2)."""
    ensure_dir(PERSIST / "ssh", 0, 0, 0o755)
    if not PERSIST_SSH_KEY.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(PERSIST_SSH_KEY)], check=True)
    os.chown(PERSIST_SSH_KEY, 0, 0)
    os.chmod(PERSIST_SSH_KEY, 0o600)
    if PERSIST_SSH_PUB.exists():
        os.chown(PERSIST_SSH_PUB, 0, 0)
        os.chmod(PERSIST_SSH_PUB, 0o644)


def main() -> None:
    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid

    # C5-M2 / C5-L3 / C6-L2: root-only /run/ob (0755 root:root); write torrc early so admin Tor stays bootable.
    ensure_dir(RUN_OB, 0, 0, 0o755)
    ensure_dir(RUN_OB / "tor-auth", tor_uid, tor_gid, 0o700)
    ensure_dir(Path("/run/sshd"), 0, 0, 0o755)

    ensure_file(RUN_OB / "tor.log", tor_uid, tor_gid, 0o640)
    ensure_file(RUN_OB / "guard.log", 0, 0, 0o640)
    ensure_file(RUN_OB / "onionbalance.log", 0, 0, 0o640)
    ensure_file(RUN_OB / "vanguards.log", 0, 0, 0o640)

    torrc_out = RUN_OB / "torrc"
    torrc_out.write_text((CONFIG_DIR / "torrc.tmpl").read_text(encoding="utf-8"), encoding="utf-8")
    os.chown(torrc_out, 0, tor_gid)
    os.chmod(torrc_out, 0o640)

    ensure_dir(PERSIST, 0, 0, 0o755)
    for d in ("tor-data", "admin-onion", "health-client-auth"):
        ensure_dir(PERSIST / d, tor_uid, tor_gid, 0o700)
    ensure_dir(PERSIST / "admin-onion/authorized_clients", tor_uid, tor_gid, 0o700, recreate_if_bad=True)
    ensure_dir(PERSIST / "ssh", 0, 0, 0o755)
    ensure_dir(PERSIST / "tor-admin", 0, 0, 0o700)

    chown_tree(PERSIST / "tor-data", tor_uid, tor_gid, 0o700, 0o600)
    chown_tree(PERSIST / "admin-onion", tor_uid, tor_gid, 0o700, 0o600)
    chown_tree(PERSIST / "health-client-auth", tor_uid, tor_gid, 0o700, 0o600)
    ensure_ssh_host_key()
    ensure_file(PERSIST / "dropped.json", 0, 0, 0o644, initial="[]\n")


if __name__ == "__main__":
    main()
'''


def _front_systemd_units() -> dict[str, str]:
    return {
        "onion-prepare.service": """[Unit]
Description=Onion Blog Front tmpfs & EndGame boot preparation
RequiresMountsFor=/run/onion
Before=onion-tor-public.service onion-tor-admin.service onion-sshd.service onion-nginx.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=120
EnvironmentFile=-/etc/onionblog/front.env
ExecStart=/usr/bin/python3 /opt/front/prepare.py
LimitCORE=0

[Install]
WantedBy=multi-user.target
""",
        "onion-tor-public.service": """[Unit]
Description=Onion Blog Front public Tor instance
After=network-online.target onion-prepare.service
Requires=onion-prepare.service

[Service]
Type=simple
ExecStart=/usr/bin/tor -f /run/onion/torrc-public
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
LimitNOFILE=1048576
LimitCORE=0

[Install]
WantedBy=multi-user.target
""",
        "onion-tor-admin.service": """[Unit]
Description=Onion Blog Front isolated admin/health Tor process
After=network-online.target onion-prepare.service
Wants=onion-prepare.service

[Service]
Type=simple
ExecStart=/usr/bin/tor -f /run/onion/torrc-admin
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
LimitNOFILE=65536
LimitCORE=0

[Install]
WantedBy=multi-user.target
""",
        "onion-sshd.service": """[Unit]
Description=Onion Blog Front loopback-only SSH/SFTP daemon
After=onion-prepare.service
Wants=onion-prepare.service

[Service]
Type=simple
RuntimeDirectory=sshd
RuntimeDirectoryPreserve=yes
ExecStart=/usr/sbin/sshd -D -e -f /etc/onionblog/front/sshd_config
Restart=always
RestartSec=3
LimitCORE=0

[Install]
WantedBy=multi-user.target
""",
        "onion-endgame-helper.service": """[Unit]
Description=Onion Blog Front EndGame allowed-hosts and captcha refresher
After=onion-prepare.service onion-tor-public.service
Requires=onion-prepare.service

[Service]
Type=simple
Environment=PYTHONPATH=/opt/pocblog
ExecStart=/usr/bin/python3 /opt/front/endgame_helper.py
Restart=always
RestartSec=5
LimitCORE=0
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
        "onion-tor-close-proxy.service": """[Unit]
Description=Onion Blog Front scoped CLOSECIRCUIT-only Tor control proxy (H7/N13)
After=onion-prepare.service onion-tor-public.service
Requires=onion-prepare.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/front/tor_close_proxy.py
Restart=always
RestartSec=3
LimitCORE=0
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
        "onion-nginx.service": """[Unit]
Description=Onion Blog Front EndGame nginx static filter
After=onion-prepare.service onion-endgame-helper.service onion-tor-close-proxy.service
Requires=onion-prepare.service

[Service]
Type=simple
ExecStart=/usr/sbin/nginx -e /run/onion/nginx-error.log -c /etc/nginx/nginx.conf
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
LimitNOFILE=1048576
LimitCORE=0
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
        "onion-health.service": """[Unit]
Description=Onion Blog Front local /status HTTP server (127.0.0.1:8081)
After=onion-prepare.service
Requires=onion-prepare.service

[Service]
Type=simple
Environment=PYTHONPATH=/opt/pocblog
ExecStart=/usr/bin/python3 /opt/front/health.py
Restart=always
RestartSec=3
LimitCORE=0
ProtectSystem=strict
ReadOnlyPaths=/run/onion /var/lib/poc/site
InaccessiblePaths=/var/lib/poc/ssh /run/onion/endgame
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
        "onion-activate.service": """[Unit]
Description=Onion Blog Front signed-bundle verifier and daily 00:00 UTC activator
After=onion-prepare.service
Requires=onion-prepare.service

[Service]
Type=simple
Environment=PYTHONPATH=/opt/pocblog
EnvironmentFile=-/etc/onionblog/front.env
ExecStart=/usr/bin/python3 /opt/front/activate.py --slot-seconds 86400
Restart=always
RestartSec=5
LimitCORE=0
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
        "onion-selfcheck.service": """[Unit]
Description=Onion Blog Front intro-point self-check daemon
After=onion-tor-public.service onion-tor-admin.service
Requires=onion-prepare.service

[Service]
Type=simple
Environment=PYTHONPATH=/opt/pocblog
ExecStart=/usr/bin/python3 /opt/front/selfcheck.py
Restart=always
RestartSec=5
LimitCORE=0
ProtectSystem=strict
ReadWritePaths=/run/onion
InaccessiblePaths=/var/lib/poc/ssh /run/onion/endgame
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
        "onion-vanguards.service": """[Unit]
Description=Onion Blog Front full Vanguards add-on
After=onion-tor-public.service
Requires=onion-tor-public.service

[Service]
Type=simple
ExecStart=/usr/local/bin/vanguards --config /etc/onionblog/front/vanguards.conf
Restart=always
RestartSec=5
LimitCORE=0
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
    }


def _balancer_systemd_units() -> dict[str, str]:
    return {
        "ob-prepare.service": """[Unit]
Description=Onion Blog Balancer tmpfs & torrc boot preparation
RequiresMountsFor=/run/ob
Before=ob-tor.service ob-sshd.service ob-guard.service onionbalance.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=120
ExecStart=/usr/bin/python3 /opt/balancer/prepare.py
LimitCORE=0

[Install]
WantedBy=multi-user.target
""",
        "ob-tor.service": """[Unit]
Description=Onion Blog Balancer Tor daemon
After=network-online.target ob-prepare.service
Requires=ob-prepare.service

[Service]
Type=simple
ExecStart=/usr/bin/tor -f /run/ob/torrc
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
LimitNOFILE=65536
LimitCORE=0

[Install]
WantedBy=multi-user.target
""",
        "ob-sshd.service": """[Unit]
Description=Onion Blog Balancer loopback-only SSH daemon
After=ob-prepare.service
Requires=ob-prepare.service

[Service]
Type=simple
RuntimeDirectory=sshd
RuntimeDirectoryPreserve=yes
ExecStart=/usr/sbin/sshd -D -e -f /etc/onionblog/balancer/sshd_config
Restart=always
RestartSec=3
LimitCORE=0

[Install]
WantedBy=multi-user.target
""",
        "ob-guard.service": """[Unit]
Description=Onion Blog Balancer front health & stolen-key guard
After=ob-tor.service
Requires=ob-prepare.service ob-tor.service

[Service]
Type=simple
Environment=PYTHONPATH=/opt/pocblog
ExecStart=/usr/bin/python3 /opt/balancer/guard.py --service-manager systemd
Restart=always
RestartSec=5
LimitCORE=0
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
        "ob-vanguards.service": """[Unit]
Description=Onion Blog Balancer full Vanguards add-on (Audit M3)
After=ob-tor.service
Requires=ob-tor.service

[Service]
Type=simple
ExecStart=/usr/local/bin/vanguards --config /etc/onionblog/balancer/vanguards.conf
Restart=always
RestartSec=5
LimitCORE=0
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
        "onionbalance.service": """[Unit]
Description=Onion Blog Onionbalance v3 master publisher (started only after tmpfs key provision)
After=ob-tor.service
Requires=ob-tor.service
ConditionPathExists=/run/ob/master.key
ConditionPathExists=/run/ob/config.yaml

[Service]
Type=simple
ExecStart=/usr/sbin/onionbalance -i 127.0.0.1 -p 9051 -c /run/ob/config.yaml -v info
Restart=always
RestartSec=5
LimitCORE=0
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
""",
    }


def patch_cap_lua_csprng(cap_lua_text: str) -> str:
    """Patch EndGame audit finding: replace Lua math.random token(32) with OpenSSL random.bytes(32)."""
    target = "local cookie_token = sha256_digest(random.token(32))"
    replacement = (
        'local raw_rnd = random.bytes(32, true) or random.bytes(32)\n'
        '    if not raw_rnd or #raw_rnd ~= 32 then error("CSPRNG failed") end\n'
        '    local cookie_token = sha256_digest(raw_rnd)'
    )
    if target not in cap_lua_text:
        if "random.bytes(32" in cap_lua_text:
            return cap_lua_text
        raise ValueError("expected `random.token(32)` line not found in cap.lua; refusing to package unpatched file")
    return cap_lua_text.replace(target, replacement, 1)


def patch_guard_for_systemd(guard_py_text: str) -> str:
    """Add `--service-manager systemd|supervisor` support to guard.py for production Debian 13 hosts."""
    if "--service-manager" in guard_py_text:
        return guard_py_text

    old_fn = """def restart_onionbalance_if_applicable(
    master_key_path: Path,
    supervisor_conf: Path,
    log_path: Path,
    *,
    echo: bool,
) -> None:"""
    new_fn = """def restart_onionbalance_if_applicable(
    master_key_path: Path,
    supervisor_conf: Path,
    log_path: Path,
    *,
    echo: bool,
    service_manager: str = "supervisor",
) -> None:
    if service_manager == "systemd":
        if not master_key_path.exists():
            log_line(log_path, "action=skip_restart_onionbalance reason=no_master_key", echo=echo)
            return
        res = subprocess.run(["systemctl", "restart", "onionbalance.service"], capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            log_line(log_path, f"action=restart_onionbalance status=error rc={res.returncode} detail={(res.stderr or res.stdout).strip()}", echo=echo)
        else:
            log_line(log_path, "action=restart_onionbalance status=ok", echo=echo)
        return"""

    if old_fn not in guard_py_text:
        raise ValueError("unexpected guard.py structure; cannot patch systemd support")

    patched = guard_py_text.replace(old_fn, new_fn, 1)
    patched = patched.replace(
        "    dry_run: bool,\n    echo: bool,\n) -> None:",
        "    dry_run: bool,\n    echo: bool,\n    service_manager: str = \"supervisor\",\n) -> None:",
        1,
    )
    patched = patched.replace(
        "        restart_onionbalance_if_applicable(\n            master_key_path, supervisor_conf, log_path, echo=echo\n        )",
        "        restart_onionbalance_if_applicable(\n            master_key_path, supervisor_conf, log_path, echo=echo, service_manager=service_manager\n        )",
        1,
    )
    patched = patched.replace(
        '    parser.add_argument(\n        "--supervisor-conf",',
        '    parser.add_argument("--service-manager", choices=["supervisor", "systemd"], default="systemd")\n'
        '    parser.add_argument(\n        "--supervisor-conf",',
        1,
    )
    patched = patched.replace(
        "            dry_run=args.dry_run,\n            echo=echo,\n        )",
        "            dry_run=args.dry_run,\n            echo=echo,\n            service_manager=args.service_manager,\n        )",
        1,
    )
    return patched


def _make_install_sh(role: str) -> str:
    tmpfs_path = "/run/onion" if role == "front" else "/run/ob"
    tmpfs_size = "256M" if role == "front" else "128M"
    bootstrap_pkgs = "tor apt-transport-tor chrony nftables sudo ca-certificates"
    if role == "front":
        tor_pkgs = (
            "nginx libnginx-mod-http-ndk libnginx-mod-http-lua "
            "libnginx-mod-http-headers-more-filter lua-resty-core lua-resty-lrucache "
            "openssh-server python3 python3-stem python3-cryptography gpgv curl"
        )
        services = (
            "onion-prepare.service onion-tor-public.service onion-tor-admin.service "
            "onion-tor-close-proxy.service onion-sshd.service onion-endgame-helper.service "
            "onion-nginx.service onion-health.service onion-activate.service "
            "onion-selfcheck.service onion-vanguards.service"
        )
        bootstrap_services = "onion-prepare.service onion-tor-admin.service onion-sshd.service"
    else:
        tor_pkgs = (
            "onionbalance openssh-server python3 python3-stem python3-cryptography "
            "python3-yaml gpgv curl"
        )
        services = "ob-prepare.service ob-tor.service ob-sshd.service ob-guard.service ob-vanguards.service"
        bootstrap_services = "ob-prepare.service ob-tor.service ob-sshd.service"

    return f"""#!/usr/bin/env bash
# Automated, idempotent Debian 13 hardening & bootstrap installer ({role})
# Implements docs/superpowers/plans/2026-12-02-onion-blog-production.md §3, §4, §5.3.
set -euo pipefail

ROLE="{role}"
KIT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
ALLOW_BOOTSTRAP_SSH=0
BOOTSTRAP_SSH_PORT=22
CAPTCHA_BIN_SRC=""
BUILD_CAPTCHA=0

usage() {{
    cat <<'EOF'
Usage: sudo bash install.sh [options]
  --allow-bootstrap-ssh        Keep temporary public SSH port open until lockdown.sh runs (prefer provider console)
  --bootstrap-ssh-port PORT    Temporary SSH port if --allow-bootstrap-ssh is set (default: 22)
  --captcha-bin PATH           Pre-built endgame-captcha binary (front role)
  --build-captcha              Build endgame-captcha offline using cargo & bundled vendor/ (front role)
EOF
}}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --allow-bootstrap-ssh) ALLOW_BOOTSTRAP_SSH=1; shift ;;
        --bootstrap-ssh-port) BOOTSTRAP_SSH_PORT="$2"; shift 2 ;;
        --captcha-bin) CAPTCHA_BIN_SRC="$2"; shift 2 ;;
        --build-captcha) BUILD_CAPTCHA=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: must run as root" >&2
    exit 1
fi

# C8-I3: verify captcha binary availability upfront for front installs before modifying the host.
if [[ "$ROLE" == "front" ]]; then
    if [[ -n "$CAPTCHA_BIN_SRC" ]]; then
        if [[ ! -f "$CAPTCHA_BIN_SRC" ]]; then
            echo "ERROR: --captcha-bin path not found: $CAPTCHA_BIN_SRC" >&2
            exit 1
        fi
    elif [[ ! -f "$KIT_DIR/bin/endgame-captcha" && ! -x /usr/local/bin/endgame-captcha ]]; then
        if [[ "$BUILD_CAPTCHA" -ne 1 || ! -d "$KIT_DIR/captcha-src" ]]; then
            echo "ERROR: endgame-captcha binary required for front install; pass --captcha-bin or --build-captcha." >&2
            exit 1
        fi
    fi
fi

echo "[1/9] Setting timezone to UTC..."
timedatectl set-timezone UTC || ln -sf /usr/share/zoneinfo/UTC /etc/localtime

echo "[2/9] Disabling swap permanently..."
swapoff -a || true
sed -i.bak -E '/^[^#].*\\sswap\\s/d' /etc/fstab
for unit in $(systemctl list-unit-files --type=swap --no-legend 2>/dev/null | awk '{{print $1}}'); do
    systemctl mask "$unit" >/dev/null 2>&1 || true
done

echo "[3/9] Installing volatile journald, core-dump/nofile limits, and tmpfs mount..."
mkdir -p /etc/systemd/journald.conf.d /etc/security/limits.d
install -m 0644 "$KIT_DIR/system/journald-volatile.conf" /etc/systemd/journald.conf.d/99-volatile.conf
rm -rf /var/log/journal
systemctl restart systemd-journald || true
if systemctl list-unit-files rsyslog.service >/dev/null 2>&1; then
    systemctl disable --now rsyslog.service >/dev/null 2>&1 || true
fi
install -m 0644 "$KIT_DIR/system/limits.conf" /etc/security/limits.d/99-onion-blog.conf

mkdir -p "{tmpfs_path}"
# C6-I1: replace any existing tmpfs fstab entry with root-only mode=0755,uid=0,gid=0.
sed -i -E '\\|^tmpfs[[:space:]]+{tmpfs_path}[[:space:]]|d' /etc/fstab
echo "tmpfs {tmpfs_path} tmpfs size={tmpfs_size},mode=0755,uid=0,gid=0,nosuid,nodev 0 0" >> /etc/fstab

echo "[4/9] Applying kernel/TCP sysctl hardening..."
modprobe tcp_bbr 2>/dev/null || true
modprobe sch_fq 2>/dev/null || true
install -m 0644 "$KIT_DIR/system/99-onion-hardening.conf" /etc/sysctl.d/99-onion-hardening.conf
sysctl --system >/dev/null

echo "[5/9] Bootstrapping Tor + apt-transport-tor + chrony NTS, then installing role packages over Tor (N7/N8)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends {bootstrap_pkgs}

# Configure chrony with ONLY authenticated NTS time servers (N8 / L-4 / L-C).
# Pin resolved IPv4 addresses into /etc/hosts during bootstrap so chrony never needs outbound
# port 53 clearnet DNS after lockdown (eliminating local resolver DNS exfiltration paths).
sed -i -E 's/^[[:space:]]*(pool|server)[[:space:]]/# disabled-unauthenticated: &/' /etc/chrony/chrony.conf
rm -f /etc/chrony/sources.d/*.sources 2>/dev/null || true
sed -i '/# onionblog-nts-pin$/d' /etc/hosts
_nts_pinned=0
for _nts_host in time.cloudflare.com nts.netnod.se ptbtime1.ptb.de; do
    _nts_ip="$(getent ahostsv4 "$_nts_host" 2>/dev/null | awk 'NR==1{{print $1}}')"
    if [[ -n "$_nts_ip" ]]; then
        echo "${{_nts_ip}} ${{_nts_host}} # onionblog-nts-pin" >> /etc/hosts
        _nts_pinned=$((_nts_pinned + 1))
    fi
done
if [[ "$_nts_pinned" -eq 0 ]]; then
    echo "ERROR: failed to resolve and pin any NTS time server into /etc/hosts; aborting before lockdown." >&2
    exit 1
fi
cat > /etc/chrony/conf.d/99-onionblog-nts.conf <<'CHREOF'
server time.cloudflare.com iburst nts
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
CHREOF
systemctl enable --now chrony >/dev/null 2>&1 || true

# Switch APT to Debian's official .onion mirrors via local Tor SOCKS 127.0.0.1:9055 (N7).
mkdir -p /etc/apt/apt.conf.d /etc/apt/sources.list.d
cat > /etc/apt/apt.conf.d/99onionblog-tor <<'APTEOF'
Acquire::tor::proxy "socks5h://127.0.0.1:9055";
Acquire::http::Proxy "socks5h://127.0.0.1:9055";
Acquire::https::Proxy "socks5h://127.0.0.1:9055";
APTEOF
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources
cat > /etc/apt/sources.list.d/debian-tor.sources <<'SRCEOF'
Types: deb
URIs: tor+http://2s4yqjx5ul6okpp3f2gaunr2syex5jgbfpfvhjbbjwnrsvobbh63q3ad.onion/debian
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: tor+http://5ajw6aqf3ep7sijnscgykj77tweg2berjtcdlpcaedrocmwgz4fqhyd.onion/debian-security
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
SRCEOF

# Start a temporary bootstrap Tor on 127.0.0.1:9055 to pull role packages (nginx/onionbalance) over Tor.
TMP_TOR_DIR="$(mktemp -d /run/bootstrap-tor.XXXXXX)"
chown debian-tor:debian-tor "$TMP_TOR_DIR"
chmod 0700 "$TMP_TOR_DIR"
su -s /bin/sh debian-tor -c "tor --SocksPort 127.0.0.1:9055 --DataDirectory $TMP_TOR_DIR --Log 'notice file $TMP_TOR_DIR/tor.log' --RunAsDaemon 1"
for _ in $(seq 1 45); do
    if grep -q "Bootstrapped 100%" "$TMP_TOR_DIR/tor.log" 2>/dev/null; then
        break
    fi
    sleep 2
done
apt-get update -qq
apt-get install -y --no-install-recommends {tor_pkgs}
pkill -u debian-tor -f "$TMP_TOR_DIR" 2>/dev/null || true
rm -rf "$TMP_TOR_DIR"

# Disable stock services that conflict with our isolated systemd units
for stock in tor tor@default nginx ssh sshd; do
    systemctl disable --now "$stock" >/dev/null 2>&1 || true
done
if [[ "$ALLOW_BOOTSTRAP_SSH" -eq 1 ]]; then
    systemctl enable --now ssh >/dev/null 2>&1 || true
fi

# Mount root-only tmpfs (C6-I1)
if ! mountpoint -q "{tmpfs_path}"; then
    mount "{tmpfs_path}" || mount -t tmpfs -o size={tmpfs_size},mode=0755,uid=0,gid=0,nosuid,nodev tmpfs "{tmpfs_path}"
fi

echo "[6/9] Installing Onion Blog application files & least-privilege forced-command SSH user `ops` (H12)..."
mkdir -p /opt/pocblog /etc/onionblog/{role} /var/lib/poc
rm -rf /opt/pocblog/pocblog
cp -a "$KIT_DIR/lib/pocblog" /opt/pocblog/pocblog

if ! id -u ops >/dev/null 2>&1; then
    useradd --system --home-dir /nonexistent --shell /bin/sh ops
fi
usermod -p '*' root || true
usermod -p '*' ops || true
cat > /usr/local/sbin/onion-ops-cmd <<'CMDEOF'
#!/bin/sh
exec sudo -n /usr/local/sbin/onion-ops-helper
CMDEOF
chmod 0755 /usr/local/sbin/onion-ops-cmd
cat > /etc/sudoers.d/onion-ops <<'SUDOEOF'
Defaults! /usr/local/sbin/onion-ops-helper env_keep += "SSH_ORIGINAL_COMMAND"
ops ALL=(root) NOPASSWD: /usr/local/sbin/onion-ops-helper
SUDOEOF
chmod 0440 /etc/sudoers.d/onion-ops

if [[ "$ROLE" == "front" ]]; then
    if ! id -u inbox >/dev/null 2>&1; then
        useradd --system --home-dir /srv/inbox-chroot --shell /usr/sbin/nologin inbox
    fi
    usermod -p '*' inbox || true
    # H7 / N13: do NOT add www-data to debian-tor; nginx uses scoped tor-close-proxy Unix socket.
    mkdir -p /opt/front /opt/vanguards /srv/inbox-chroot/upload /etc/nginx/lua /etc/nginx/resty/resty /etc/nginx/sites-enabled
    rm -f /etc/nginx/sites-enabled/default
    rm -rf /var/log/nginx/*

    cp -a "$KIT_DIR/app/front/"* /opt/front/
    chmod 0755 /opt/front/*.py
    install -m 0755 "$KIT_DIR/sbin/onion-ops-helper" /usr/local/sbin/onion-ops-helper
    cp -a "$KIT_DIR/config/front/"* /etc/onionblog/front/
    if [[ ! -f /etc/onionblog/front.env ]]; then
        install -m 0644 "$KIT_DIR/config/front.env" /etc/onionblog/front.env
    fi

    rm -rf /opt/vanguards/vanguards
    cp -a "$KIT_DIR/vanguards" /opt/vanguards/vanguards
    cat > /usr/local/bin/vanguards <<'VGEOF'
#!/usr/bin/env python3
import sys
sys.path.insert(0, "/opt/vanguards")
from vanguards.main import main
if __name__ == "__main__":
    main()
VGEOF
    chmod 0755 /usr/local/bin/vanguards

    cp -a "$KIT_DIR/endgame/vendor-lua/resty/"* /etc/nginx/resty/resty/
    install -m 0644 "$KIT_DIR/endgame/nginx.conf" /etc/nginx/nginx.conf
    install -m 0644 "$KIT_DIR/endgame/site.conf" /etc/nginx/sites-enabled/site.conf
    install -m 0644 "$KIT_DIR/endgame/cap.lua" /etc/nginx/lua/cap.lua
    cp -a "$KIT_DIR/endgame/resty/"* /etc/nginx/resty/

    if [[ -n "$CAPTCHA_BIN_SRC" ]]; then
        install -m 0755 "$CAPTCHA_BIN_SRC" /usr/local/bin/endgame-captcha
    elif [[ -f "$KIT_DIR/bin/endgame-captcha" ]]; then
        install -m 0755 "$KIT_DIR/bin/endgame-captcha" /usr/local/bin/endgame-captcha
    elif [[ "$BUILD_CAPTCHA" -eq 1 && -d "$KIT_DIR/captcha-src" ]]; then
        (cd "$KIT_DIR/captcha-src" && cargo build --offline --frozen --release)
        install -m 0755 "$KIT_DIR/captcha-src/target/release/captcha" /usr/local/bin/endgame-captcha
    elif [[ ! -x /usr/local/bin/endgame-captcha ]]; then
        echo "ERROR: /usr/local/bin/endgame-captcha missing; pass --captcha-bin or --build-captcha." >&2
        exit 1
    fi
else
    mkdir -p /opt/balancer /opt/vanguards
    cp -a "$KIT_DIR/app/balancer/"* /opt/balancer/
    chmod 0755 /opt/balancer/*.py
    install -m 0755 "$KIT_DIR/sbin/onion-ops-helper" /usr/local/sbin/onion-ops-helper
    cp -a "$KIT_DIR/config/balancer/"* /etc/onionblog/balancer/
    rm -rf /opt/vanguards/vanguards
    cp -a "$KIT_DIR/vanguards" /opt/vanguards/vanguards
    cat > /usr/local/bin/vanguards <<'VGEOF'
#!/usr/bin/env python3
import sys
sys.path.insert(0, "/opt/vanguards")
from vanguards.main import main
if __name__ == "__main__":
    main()
VGEOF
    chmod 0755 /usr/local/bin/vanguards
fi

echo "[7/9] Installing systemd units & nftables firewall..."
mkdir -p /etc/onionblog
printf "systemd\n" > /etc/onionblog/systemd-mode
chmod 0644 /etc/onionblog/systemd-mode
cp -a "$KIT_DIR/systemd/"*.service /etc/systemd/system/
install -m 0644 "$KIT_DIR/system/nftables-strict.conf" /etc/onionblog/nftables-strict.conf
install -m 0755 "$KIT_DIR/lockdown.sh" /usr/local/sbin/onionblog-lockdown
if [[ "$ALLOW_BOOTSTRAP_SSH" -eq 1 ]]; then
    sed "s/__SSH_PORT__/$BOOTSTRAP_SSH_PORT/g" "$KIT_DIR/system/nftables-bootstrap.conf.tmpl" > /etc/nftables.conf
else
    cp /etc/onionblog/nftables-strict.conf /etc/nftables.conf
fi
chmod 0644 /etc/nftables.conf
systemctl enable nftables >/dev/null 2>&1 || true
nft -f /etc/nftables.conf

systemctl daemon-reload
systemctl enable {services} >/dev/null 2>&1 || true

echo "[8/9] Starting bootstrap Tor/SSH services to generate admin onion & SSH host key..."
systemctl start {bootstrap_services}

echo "[9/9] Waiting for admin onion hostname & SSH host key..."
for _ in $(seq 1 60); do
    if [[ -s /var/lib/poc/admin-onion/hostname && -s /var/lib/poc/ssh/ssh_host_ed25519_key.pub ]]; then
        if [[ "$ROLE" != "front" || -s /run/onion/health-onion/hostname ]]; then
            break
        fi
    fi
    sleep 2
done

ADMIN_ONION="$(PYTHONPATH=/opt/pocblog python3 -c 'from pathlib import Path; from pocblog.safefs import read_onion_hostname_safe; print(read_onion_hostname_safe(Path("/var/lib/poc/admin-onion/hostname")))')"
SSH_HOST_KEY="$(tr -d '\\r\\n' < /var/lib/poc/ssh/ssh_host_ed25519_key.pub)"
HEALTH_ONION=""
if [[ "$ROLE" == "front" ]]; then
    HEALTH_ONION="$(PYTHONPATH=/opt/pocblog python3 -c 'from pathlib import Path; from pocblog.safefs import read_onion_hostname_safe; print(read_onion_hostname_safe(Path("/run/onion/health-onion/hostname")))')"
fi
# C8-I2: fail closed if Tor did not produce valid v3 hostnames or SSH host key is empty.
if [[ -z "$ADMIN_ONION" || -z "$SSH_HOST_KEY" ]]; then
    echo "ERROR: failed to obtain valid ADMIN_ONION or SSH_HOST_KEY; bootstrap incomplete." >&2
    exit 1
fi
if [[ "$ROLE" == "front" && -z "$HEALTH_ONION" ]]; then
    echo "ERROR: failed to obtain valid HEALTH_ONION on front; bootstrap incomplete." >&2
    exit 1
fi

python3 - "$ROLE" "$ADMIN_ONION" "$HEALTH_ONION" "$SSH_HOST_KEY" <<'PYEOF' > /root/enrollment.json
import json, sys
role, admin_onion, health_onion, hk = sys.argv[1:5]
data = {{"role": role, "admin_onion": admin_onion, "ssh_host_key": hk}}
if role == "front":
    data["health_onion"] = health_onion
print(json.dumps(data, indent=2, sort_keys=True))
PYEOF
chmod 0600 /root/enrollment.json

echo ""
echo "=== BOOTSTRAP COMPLETE ({role}) ==="
echo "Copy this JSON to your operator workstation and run: ops/blogctl enroll --name <name> --enrollment enrollment.json"
cat /root/enrollment.json
"""


def _make_lockdown_sh(role: str) -> str:
    if role == "front":
        start_units = (
            "onion-prepare.service onion-tor-public.service onion-tor-admin.service "
            "onion-tor-close-proxy.service onion-sshd.service onion-endgame-helper.service "
            "onion-nginx.service onion-health.service onion-activate.service "
            "onion-selfcheck.service onion-vanguards.service"
        )
        restart_tor = "onion-tor-admin.service onion-tor-public.service"
    else:
        start_units = "ob-prepare.service ob-tor.service ob-sshd.service ob-guard.service ob-vanguards.service"
        restart_tor = "ob-tor.service"

    return f"""#!/usr/bin/env bash
# Finalize VPS lockdown after public enrollment keys are installed ({role}).
# Disables temporary public SSH, enforces strict zero-inbound nftables, starts all services,
# and verifies zero non-loopback listening sockets.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: must run as root" >&2
    exit 1
fi

echo "[1/4] Disabling public SSH daemon permanently..."
systemctl disable --now ssh sshd 2>/dev/null || true
# C6-L3: stopping stock ssh.service may remove its RuntimeDirectory=/run/sshd; recreate immediately.
install -d -m 0755 -o root -g root /run/sshd

echo "[2/4] Activating strict zero-inbound nftables ruleset..."
cp /etc/onionblog/nftables-strict.conf /etc/nftables.conf
chmod 0644 /etc/nftables.conf
nft -f /etc/nftables.conf
systemctl enable nftables >/dev/null 2>&1 || true

echo "[3/4] Restarting Onion Blog services..."
systemctl restart {restart_tor}
systemctl start {start_units}

echo "[4/4] Verifying zero non-loopback listening sockets (ss -Hltn / ss -Hlun)..."
# N20: allow full 127.0.0.0/8 loopback (e.g. systemd-resolved 127.0.0.53/54) and [::1].
NON_LO="$(
    {{ ss -Hltn; ss -Hlun; }} | awk '{{print $4}}' | grep -Ev '^(127\\.[0-9]+\\.[0-9]+\\.[0-9]+:|\\[::1\\]:)' || true
)"
if [[ -n "$NON_LO" ]]; then
    echo "ERROR: non-loopback listening sockets detected:" >&2
    echo "$NON_LO" >&2
    exit 1
fi

rm -f /root/enrollment.json
echo "LOCKDOWN OK ({role}): zero public listeners, nftables default-drop active."
"""


def _assert_clean_archive_member(rel_path: str) -> None:
    for pat in FORBIDDEN_BUNDLE_PATTERNS:
        if pat.search(rel_path):
            raise RuntimeError(f"refusing to include sensitive/forbidden file in bootstrap kit: {rel_path}")


def _copy_clean_tree(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for item in sorted(src.rglob("*")):
        rel = item.relative_to(src)
        if "__pycache__" in rel.parts or item.suffix == ".pyc":
            continue
        _assert_clean_archive_member(rel.as_posix())
        target = dst / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_bootstrap_bundle(
    role: str,
    out_dir: Path,
    *,
    poc_dir: Path = POC_DIR,
    captcha_bin: Path | None = None,
    include_captcha_source: bool = False,
) -> dict[str, Any]:
    """Build a self-contained Debian 13 production bootstrap tarball + SHA256SUMS for *role*."""
    if role not in {"front", "balancer"}:
        raise ValueError(f"role must be 'front' or 'balancer', got {role!r}")

    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=f"onionblog-kit-{role}-") as tmp_str:
        stage = Path(tmp_str) / f"onionblog-{role}-bootstrap"
        stage.mkdir(parents=True)

        # 1. Shared system hardening configs
        sys_dir = stage / "system"
        sys_dir.mkdir()
        (sys_dir / "journald-volatile.conf").write_text(_JOURNALD_VOLATILE, encoding="utf-8")
        (sys_dir / "limits.conf").write_text(_LIMITS_PROD, encoding="utf-8")
        (sys_dir / "nftables-strict.conf").write_text(_NFTABLES_STRICT, encoding="utf-8")
        (sys_dir / "nftables-bootstrap.conf.tmpl").write_text(_NFTABLES_BOOTSTRAP_TEMPLATE, encoding="utf-8")

        sysctl_src = poc_dir / "endgame" / "kept" / "sysctl.conf"
        sysctl_text = sysctl_src.read_text(encoding="utf-8").replace("\r\n", "\n").rstrip() + (
            "\n# Audit H8/C5-I5: disable suid dumps, core dumps to disk, and pin link protections\n"
            "fs.suid_dumpable = 0\n"
            "fs.protected_hardlinks = 1\n"
            "fs.protected_symlinks = 1\n"
            "kernel.core_pattern = |/bin/false\n"
        )
        (sys_dir / "99-onion-hardening.conf").write_text(sysctl_text, encoding="utf-8")

        # 2. Shared stdlib pocblog library (never copy tests)
        _copy_clean_tree(poc_dir / "lib" / "pocblog", stage / "lib" / "pocblog")

        # 3. Role-specific application scripts, configs, and systemd units
        sd_dir = stage / "systemd"
        sd_dir.mkdir()
        sbin_dir = stage / "sbin"
        sbin_dir.mkdir()

        # Import narrow bandguards HSSR_JOINED patch helper (N11).
        import importlib.util as _ilu
        _pb_spec = _ilu.spec_from_file_location("patch_bandguards", poc_dir / "front" / "patch_bandguards.py")
        assert _pb_spec is not None and _pb_spec.loader is not None
        _pb_mod = _ilu.module_from_spec(_pb_spec)
        _pb_spec.loader.exec_module(_pb_mod)

        if role == "front":
            app_dir = stage / "app" / "front"
            app_dir.mkdir(parents=True)
            for fname in ("activate.py", "health.py", "selfcheck.py", "endgame_helper.py", "tor_close_proxy.py"):
                shutil.copy2(poc_dir / "front" / fname, app_dir / fname)
            (app_dir / "prepare.py").write_text(_FRONT_PREPARE_PY, encoding="utf-8")
            shutil.copy2(poc_dir / "front" / "ops_helper.py", sbin_dir / "onion-ops-helper")
            os.chmod(sbin_dir / "onion-ops-helper", 0o755)

            cfg_dir = stage / "config" / "front"
            cfg_dir.mkdir(parents=True)
            (cfg_dir / "torrc-public.tmpl").write_text(_FRONT_TORRC_PUBLIC_PROD, encoding="utf-8")
            (cfg_dir / "torrc-admin.tmpl").write_text(_FRONT_TORRC_ADMIN_PROD, encoding="utf-8")
            (cfg_dir / "vanguards.conf").write_text(_VANGUARDS_PROD_CONF, encoding="utf-8")
            shutil.copy2(poc_dir / "front" / "sshd_config", cfg_dir / "sshd_config")
            (stage / "config" / "front.env").write_text(_FRONT_ENV_DEFAULT, encoding="utf-8")

            # Vanguards package with narrow Tor 0.4.9 HSSR_JOINED 1-cell patch (N11).
            _copy_clean_tree(poc_dir / "front" / "vanguards" / "upstream" / "src" / "vanguards", stage / "vanguards")
            bg_file = stage / "vanguards" / "bandguards.py"
            bg_file.write_text(_pb_mod.patch_bandguards_text(bg_file.read_text(encoding="utf-8")), encoding="utf-8")

            # EndGame nginx + Lua (with CSPRNG entropy fix verified!)
            eg_dir = stage / "endgame"
            eg_dir.mkdir()
            shutil.copy2(poc_dir / "front" / "nginx" / "endgame" / "nginx.conf", eg_dir / "nginx.conf")
            shutil.copy2(poc_dir / "front" / "nginx" / "endgame" / "site.conf", eg_dir / "site.conf")
            raw_cap = (poc_dir / "front" / "nginx" / "endgame" / "lua" / "cap.lua").read_text(encoding="utf-8")
            (eg_dir / "cap.lua").write_text(patch_cap_lua_csprng(raw_cap), encoding="utf-8")
            _copy_clean_tree(poc_dir / "front" / "nginx" / "endgame" / "resty", eg_dir / "resty")
            _copy_clean_tree(poc_dir / "endgame" / "vendor-lua" / "resty", eg_dir / "vendor-lua" / "resty")

            if captcha_bin is not None:
                bin_dir = stage / "bin"
                bin_dir.mkdir()
                shutil.copy2(captcha_bin, bin_dir / "endgame-captcha")
                os.chmod(bin_dir / "endgame-captcha", 0o755)
            elif include_captcha_source:
                csrc = stage / "captcha-src"
                _copy_clean_tree(poc_dir / "endgame" / "kept" / "sourcecode" / "captcha-source", csrc)
                _copy_clean_tree(poc_dir / "endgame" / "vendor", csrc / "vendor")
                (csrc / ".cargo").mkdir(exist_ok=True)
                shutil.copy2(poc_dir / "endgame" / "cargo-config.toml", csrc / ".cargo" / "config.toml")

            for unit_name, unit_body in _front_systemd_units().items():
                (sd_dir / unit_name).write_text(unit_body, encoding="utf-8")
        else:
            app_dir = stage / "app" / "balancer"
            app_dir.mkdir(parents=True)
            raw_guard = (poc_dir / "balancer" / "guard.py").read_text(encoding="utf-8")
            (app_dir / "guard.py").write_text(patch_guard_for_systemd(raw_guard), encoding="utf-8")
            (app_dir / "prepare.py").write_text(_BALANCER_PREPARE_PY, encoding="utf-8")
            shutil.copy2(poc_dir / "balancer" / "ops_helper.py", sbin_dir / "onion-ops-helper")
            os.chmod(sbin_dir / "onion-ops-helper", 0o755)

            cfg_dir = stage / "config" / "balancer"
            cfg_dir.mkdir(parents=True)
            (cfg_dir / "torrc.tmpl").write_text(_BALANCER_TORRC_PROD, encoding="utf-8")
            (cfg_dir / "vanguards.conf").write_text(_BALANCER_VANGUARDS_CONF, encoding="utf-8")
            shutil.copy2(poc_dir / "balancer" / "sshd_config", cfg_dir / "sshd_config")
            _copy_clean_tree(poc_dir / "front" / "vanguards" / "upstream" / "src" / "vanguards", stage / "vanguards")
            bg_file = stage / "vanguards" / "bandguards.py"
            bg_file.write_text(_pb_mod.patch_bandguards_text(bg_file.read_text(encoding="utf-8")), encoding="utf-8")

            for unit_name, unit_body in _balancer_systemd_units().items():
                (sd_dir / unit_name).write_text(unit_body, encoding="utf-8")

        # 4. Install & lockdown scripts
        install_path = stage / "install.sh"
        install_path.write_text(_make_install_sh(role), encoding="utf-8")
        os.chmod(install_path, 0o755)

        lockdown_path = stage / "lockdown.sh"
        lockdown_path.write_text(_make_lockdown_sh(role), encoding="utf-8")
        os.chmod(lockdown_path, 0o755)

        # 5. Final clean-tree audit across the entire staged kit
        file_count = 0
        for p in sorted(stage.rglob("*")):
            rel = p.relative_to(stage).as_posix()
            _assert_clean_archive_member(rel)
            if p.is_file():
                file_count += 1

        tar_path = out_dir / f"onionblog-{role}-bootstrap.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            for p in sorted(stage.rglob("*")):
                arcname = p.relative_to(stage.parent).as_posix()
                info = tf.gettarinfo(str(p), arcname=arcname)
                info.uid = 0
                info.gid = 0
                info.uname = "root"
                info.gname = "root"
                if p.is_file():
                    with p.open("rb") as fh:
                        tf.addfile(info, fh)
                else:
                    tf.addfile(info)

        digest = _sha256_file(tar_path)
        sums_path = out_dir / f"onionblog-{role}-bootstrap.tar.gz.sha256"
        sums_path.write_text(f"{digest}  {tar_path.name}\n", encoding="utf-8")

        # Verify scripts are executable inside tarball
        assert os.stat(install_path).st_mode & stat.S_IXUSR

        return {
            "role": role,
            "tarball": str(tar_path),
            "sha256": digest,
            "sha256_file": str(sums_path),
            "files": file_count,
            "cap_lua_csprng_patched": role == "front",
        }
