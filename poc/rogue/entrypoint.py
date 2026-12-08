#!/usr/bin/env python3
"""Rogue test-fixture entrypoint for local tornet integration scenarios.

Supports two modes selected via the ROGUE_MODE environment variable:
- front-clone: waits for a cloned front's hidden-service keys under /run/onion/instance,
  serves a page containing ROGUE via local nginx, and launches Tor with that key.
- master-hijack: waits for /run/ob/master.key and /srv/forged/address.txt.asc, serves
  /srv/forged via local nginx, starts an Onionbalance instance hidden service, and
  runs onionbalance to publish the master address pointing at that instance.
"""

from __future__ import annotations

from datetime import datetime, timezone
import grp
import os
from pathlib import Path
import pwd
import signal
import subprocess
import sys
import time
from typing import Callable

from cryptography.hazmat.primitives import serialization
from stem.control import Controller
from stem.descriptor.hidden_service import HiddenServiceDescriptorV3

from pocblog.obconfig import render_ob_config

RUN_ONION = Path("/run/onion")
RUN_OB = Path("/run/ob")
INSTANCE_DIR = RUN_ONION / "instance"
TOR_DATA_DIR = RUN_ONION / "tor-public"
NGINX_TMP_DIR = RUN_ONION / "nginx-tmp"
ROGUE_SITE_DIR = Path("/srv/rogue-site")
FORGED_DIR = Path("/srv/forged")
CLIENT_CONF = Path("/etc/poc/tornet/client.conf")

ROGUE_LOG = RUN_ONION / "rogue.log"
TOR_LOG = RUN_ONION / "tor.log"
TORRC_PATH = RUN_ONION / "torrc"
NGINX_CONF_PATH = RUN_ONION / "nginx.conf"
OB_CONFIG_PATH = RUN_OB / "config.yaml"
OB_LOG_PATH = RUN_OB / "onionbalance.log"
MASTER_KEY_PATH = RUN_OB / "master.key"

_CHILDREN: list[tuple[str, subprocess.Popen[bytes]]] = []
_STOP_REQUESTED = False


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg: str) -> None:
    line = f"{utc_now_iso()} {msg}"
    try:
        ROGUE_LOG.parent.mkdir(parents=True, exist_ok=True)
        with ROGUE_LOG.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
    except OSError:
        pass
    print(line, flush=True)


def ensure_dir(path: Path, uid: int, gid: int, mode: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def ensure_file(path: Path, uid: int, gid: int, mode: int, initial: str = "") -> None:
    if not path.exists():
        path.write_text(initial, encoding="utf-8")
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def chown_tree(root: Path, uid: int, gid: int, dir_mode: int, file_mode: int) -> None:
    os.chown(root, uid, gid)
    os.chmod(root, dir_mode)
    for dirpath, _dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        os.chown(d, uid, gid)
        os.chmod(d, dir_mode)
        for name in filenames:
            f = d / name
            if not f.is_symlink():
                os.chown(f, uid, gid)
                os.chmod(f, file_mode)


def _handle_signal(signum: int, _frame: object) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True
    log(f"received signal {signum}, shutting down children")
    terminate_children()


def terminate_children() -> None:
    for name, proc in reversed(_CHILDREN):
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
    deadline = time.monotonic() + 5.0
    for name, proc in reversed(_CHILDREN):
        if proc.poll() is not None:
            continue
        remaining = max(0.1, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            log(f"killing unresponsive child {name} (pid={proc.pid})")
            try:
                proc.kill()
            except OSError:
                pass


def wait_for_condition(
    predicate: Callable[[], bool],
    timeout_s: float,
    interval_s: float = 0.5,
) -> bool:
    deadline = time.monotonic() + timeout_s
    while not _STOP_REQUESTED:
        if predicate():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(interval_s, remaining))
    return False


def wait_for_nonempty_files(paths: list[Path], timeout_s: float = 180.0) -> bool:
    def _ready() -> bool:
        for p in paths:
            try:
                if not p.is_file() or p.stat().st_size == 0:
                    return False
            except OSError:
                return False
        return True

    if not wait_for_condition(_ready, timeout_s=timeout_s, interval_s=0.5):
        return False
    # Brief settle window in case the last file is mid-write.
    time.sleep(0.2)
    return _ready()


def wait_for_client_conf(timeout_s: float = 60.0) -> bool:
    return wait_for_condition(lambda: CLIENT_CONF.is_file(), timeout_s=timeout_s, interval_s=0.5)


def prepare_common_runtime(tor_uid: int, tor_gid: int, www_uid: int, www_gid: int) -> None:
    ensure_dir(RUN_ONION, 0, tor_gid, 0o1775)
    ensure_dir(TOR_DATA_DIR, tor_uid, tor_gid, 0o700)
    ensure_dir(NGINX_TMP_DIR, www_uid, www_gid, 0o700)
    for sub in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
        ensure_dir(NGINX_TMP_DIR / sub, www_uid, www_gid, 0o700)

    ensure_file(TOR_LOG, tor_uid, tor_gid, 0o640)
    ensure_file(RUN_ONION / "nginx-error.log", 0, 0, 0o644)
    ensure_file(ROGUE_LOG, 0, 0, 0o644)


def write_nginx_conf(root_dir: Path) -> Path:
    conf = f"""daemon off;
user www-data;
worker_processes auto;
pid /run/onion/nginx.pid;
error_log /run/onion/nginx-error.log warn;

events {{
    worker_connections 1024;
}}

http {{
    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    access_log off;
    sendfile on;
    server_tokens off;

    client_body_temp_path /run/onion/nginx-tmp/client_body;
    proxy_temp_path /run/onion/nginx-tmp/proxy;
    fastcgi_temp_path /run/onion/nginx-tmp/fastcgi;
    uwsgi_temp_path /run/onion/nginx-tmp/uwsgi;
    scgi_temp_path /run/onion/nginx-tmp/scgi;

    server {{
        listen 127.0.0.1:8080 proxy_protocol;
        server_name _;

        access_log off;
        root {root_dir};
        index index.html;

        location / {{
            try_files $uri $uri/ =404;
        }}
    }}
}}
"""
    NGINX_CONF_PATH.write_text(conf, encoding="utf-8")
    os.chown(NGINX_CONF_PATH, 0, 0)
    os.chmod(NGINX_CONF_PATH, 0o644)
    return NGINX_CONF_PATH


def spawn_child(
    name: str,
    cmd: list[str],
    *,
    stdout_path: Path | None = None,
) -> subprocess.Popen[bytes]:
    if stdout_path is not None:
        fh = stdout_path.open("ab")
        proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT)
        fh.close()
    else:
        proc = subprocess.Popen(cmd)
    _CHILDREN.append((name, proc))
    log(f"started {name} (pid={proc.pid})")
    return proc


def _refresh_front_clone_descriptor(num_intros: int) -> None:
    try:
        with Controller.from_port(address="127.0.0.1", port=9051) as ctrl:
            ctrl.authenticate()
            ctrl.set_options(
                [
                    ("HiddenServiceDir", str(INSTANCE_DIR)),
                    ("HiddenServicePort", "80 127.0.0.1:8080"),
                    ("HiddenServiceExportCircuitID", "haproxy"),
                    ("HiddenServiceNumIntroductionPoints", str(num_intros)),
                ]
            )
    except Exception:
        pass


def supervise_children(*, republish_tor_every_s: float | None = None) -> int:
    last_refresh = time.monotonic()
    next_intros = 4
    while not _STOP_REQUESTED:
        for name, proc in _CHILDREN:
            rc = proc.poll()
            if rc is not None:
                log(f"child {name} exited unexpectedly with rc={rc}")
                terminate_children()
                return rc if rc != 0 else 1
        if republish_tor_every_s is not None and (time.monotonic() - last_refresh) >= republish_tor_every_s:
            last_refresh = time.monotonic()
            if next_intros <= 20:
                _refresh_front_clone_descriptor(next_intros)
                next_intros += 1
            else:
                # Cycle tor cleanly after reaching Tor's 20 intro-point cap.
                for idx, (name, proc) in enumerate(_CHILDREN):
                    if name == "tor":
                        try:
                            proc.terminate()
                            proc.wait(timeout=5)
                        except Exception:
                            try:
                                proc.kill()
                            except OSError:
                                pass
                        new_proc = subprocess.Popen(["/usr/bin/tor", "-f", str(TORRC_PATH)])
                        _CHILDREN[idx] = ("tor", new_proc)
                        log(f"restarted tor for fresh descriptor cycle (pid={new_proc.pid})")
                        next_intros = 4
                        break
        time.sleep(0.5)
    terminate_children()
    return 0


def derive_master_onion_address(key_path: Path) -> str:
    env_override = os.environ.get("ROGUE_MASTER_ADDR", "").strip().lower()
    if env_override:
        return env_override if env_override.endswith(".onion") else f"{env_override}.onion"

    key_bytes = key_path.read_bytes()
    priv = None
    try:
        priv = serialization.load_pem_private_key(key_bytes, password=None)
    except ValueError:
        try:
            from onionbalance.hs_v3 import tor_ed25519

            priv = tor_ed25519.load_tor_key_from_disk(key_bytes)
        except Exception as exc:
            raise RuntimeError(f"failed to parse master key {key_path}: {exc}") from exc

    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    addr = HiddenServiceDescriptorV3.address_from_identity_key(pub_raw).strip().lower()
    return addr if addr.endswith(".onion") else f"{addr}.onion"


def wait_for_tor_bootstrap(
    control_port: int = 9051,
    *,
    require_hostname: bool = False,
    timeout_s: float = 120.0,
) -> str | None:
    hostname_path = INSTANCE_DIR / "hostname"

    def _ready() -> bool:
        for name, proc in _CHILDREN:
            if proc.poll() is not None:
                return True
        if require_hostname:
            if not hostname_path.is_file() or hostname_path.stat().st_size == 0:
                return False
            hn = hostname_path.read_text(encoding="utf-8").strip().lower()
            if not hn.endswith(".onion"):
                return False
        try:
            with Controller.from_port(address="127.0.0.1", port=control_port) as ctrl:
                ctrl.authenticate()
                phase = ctrl.get_info("status/bootstrap-phase")
                return "PROGRESS=100" in phase
        except Exception:
            return False

    if not wait_for_condition(_ready, timeout_s=timeout_s, interval_s=1.0):
        return None
    for name, proc in _CHILDREN:
        if proc.poll() is not None:
            return None
    if require_hostname:
        return hostname_path.read_text(encoding="utf-8").strip().lower()
    return ""


def run_front_clone(tor_uid: int, tor_gid: int, www_uid: int, www_gid: int) -> int:
    prepare_common_runtime(tor_uid, tor_gid, www_uid, www_gid)

    ensure_dir(ROGUE_SITE_DIR, 0, 0, 0o755)
    index_html = ROGUE_SITE_DIR / "index.html"
    index_html.write_text("<html><body>ROGUE</body></html>\n", encoding="utf-8")
    os.chown(index_html, 0, 0)
    os.chmod(index_html, 0o644)

    required_files = [
        INSTANCE_DIR / "hs_ed25519_secret_key",
        INSTANCE_DIR / "hs_ed25519_public_key",
        INSTANCE_DIR / "hostname",
    ]
    log("front-clone waiting up to 180s for cloned instance key files")
    if not wait_for_nonempty_files(required_files, timeout_s=180.0):
        log("ERROR: timed out waiting for /run/onion/instance key files")
        return 1

    # Ensure hostname file is complete before starting Tor.
    if not wait_for_condition(
        lambda: (INSTANCE_DIR / "hostname").read_text(encoding="utf-8").strip().lower().endswith(".onion"),
        timeout_s=10.0,
        interval_s=0.2,
    ):
        log("ERROR: /run/onion/instance/hostname did not contain a valid .onion address")
        return 1

    chown_tree(INSTANCE_DIR, tor_uid, tor_gid, 0o700, 0o600)
    hostname = (INSTANCE_DIR / "hostname").read_text(encoding="utf-8").strip().lower()

    nginx_conf = write_nginx_conf(ROGUE_SITE_DIR)
    spawn_child("nginx", ["/usr/sbin/nginx", "-c", str(nginx_conf)])

    torrc_text = "\n".join(
        [
            "%include /etc/poc/tornet/client.conf",
            "",
            "User debian-tor",
            "DataDirectory /run/onion/tor-public",
            "Log notice file /run/onion/tor.log",
            "",
            "SocksPort 0",
            "ControlPort 127.0.0.1:9051",
            "CookieAuthentication 1",
            "CookieAuthFile /run/onion/tor.authcookie",
            "CookieAuthFileGroupReadable 1",
            "",
            "HiddenServiceDir /run/onion/instance",
            "HiddenServicePort 80 127.0.0.1:8080",
            "HiddenServiceExportCircuitID haproxy",
            "HiddenServiceNumIntroductionPoints 3",
            "",
        ]
    )
    TORRC_PATH.write_text(torrc_text, encoding="utf-8")
    os.chown(TORRC_PATH, 0, tor_gid)
    os.chmod(TORRC_PATH, 0o640)

    if not wait_for_client_conf(timeout_s=60.0):
        log("ERROR: /etc/poc/tornet/client.conf not found within 60s")
        terminate_children()
        return 1

    spawn_child("tor", ["/usr/bin/tor", "-f", str(TORRC_PATH)])
    log(f"front-clone active hostname={hostname}")

    return supervise_children(republish_tor_every_s=12.0)


def run_master_hijack(tor_uid: int, tor_gid: int, www_uid: int, www_gid: int) -> int:
    prepare_common_runtime(tor_uid, tor_gid, www_uid, www_gid)
    ensure_dir(RUN_OB, 0, tor_gid, 0o1775)
    ensure_dir(INSTANCE_DIR, tor_uid, tor_gid, 0o700)
    ensure_dir(FORGED_DIR, 0, 0, 0o755)
    ensure_file(OB_LOG_PATH, 0, 0, 0o640)

    forged_stmt = FORGED_DIR / "address.txt.asc"
    log("master-hijack waiting up to 180s for /run/ob/master.key and /srv/forged/address.txt.asc")
    if not wait_for_nonempty_files([MASTER_KEY_PATH, forged_stmt], timeout_s=180.0):
        log("ERROR: timed out waiting for master.key and forged address.txt.asc")
        return 1

    os.chown(MASTER_KEY_PATH, 0, 0)
    os.chmod(MASTER_KEY_PATH, 0o600)
    os.chown(forged_stmt, 0, 0)
    os.chmod(forged_stmt, 0o644)

    master_addr = derive_master_onion_address(MASTER_KEY_PATH)
    log(f"master-hijack derived master={master_addr}")

    nginx_conf = write_nginx_conf(FORGED_DIR)
    spawn_child("nginx", ["/usr/sbin/nginx", "-c", str(nginx_conf)])

    ob_instance_cfg = INSTANCE_DIR / "ob_config"
    ob_instance_cfg.write_text(f"MasterOnionAddress {master_addr}\n", encoding="utf-8")
    os.chown(ob_instance_cfg, tor_uid, tor_gid)
    os.chmod(ob_instance_cfg, 0o600)

    torrc_text = "\n".join(
        [
            "%include /etc/poc/tornet/client.conf",
            "",
            "User debian-tor",
            "DataDirectory /run/onion/tor-public",
            "Log notice file /run/onion/tor.log",
            "",
            "SocksPort 127.0.0.1:9050",
            "ControlPort 127.0.0.1:9051",
            "CookieAuthentication 1",
            "CookieAuthFile /run/onion/tor.authcookie",
            "CookieAuthFileGroupReadable 1",
            "",
            "HiddenServiceDir /run/onion/instance",
            "HiddenServicePort 80 127.0.0.1:8080",
            "HiddenServiceExportCircuitID haproxy",
            "HiddenServiceOnionbalanceInstance 1",
            "HiddenServiceNumIntroductionPoints 3",
            "",
        ]
    )
    TORRC_PATH.write_text(torrc_text, encoding="utf-8")
    os.chown(TORRC_PATH, 0, tor_gid)
    os.chmod(TORRC_PATH, 0o640)

    if not wait_for_client_conf(timeout_s=60.0):
        log("ERROR: /etc/poc/tornet/client.conf not found within 60s")
        terminate_children()
        return 1

    spawn_child("tor", ["/usr/bin/tor", "-f", str(TORRC_PATH)])

    instance_hostname = wait_for_tor_bootstrap(
        control_port=9051,
        require_hostname=True,
        timeout_s=120.0,
    )
    if not instance_hostname:
        log("ERROR: tor did not bootstrap or generate instance hostname within 120s")
        terminate_children()
        return 1

    ob_yaml = render_ob_config(str(MASTER_KEY_PATH), [("rogue1", instance_hostname)])
    OB_CONFIG_PATH.write_text(ob_yaml, encoding="utf-8")
    os.chown(OB_CONFIG_PATH, 0, 0)
    os.chmod(OB_CONFIG_PATH, 0o600)

    log(f"master-hijack active master={master_addr} instance={instance_hostname}")

    spawn_child(
        "onionbalance",
        [
            "/usr/sbin/onionbalance",
            "-i",
            "127.0.0.1",
            "-p",
            "9051",
            "-c",
            str(OB_CONFIG_PATH),
            "--is-testnet",
            "-v",
            "info",
        ],
        stdout_path=OB_LOG_PATH,
    )

    return supervise_children()


def main() -> int:
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    tor_uid = pwd.getpwnam("debian-tor").pw_uid
    tor_gid = grp.getgrnam("debian-tor").gr_gid
    www_uid = pwd.getpwnam("www-data").pw_uid
    www_gid = grp.getgrnam("www-data").gr_gid

    mode = os.environ.get("ROGUE_MODE", "front-clone").strip().lower()
    if mode == "front-clone":
        return run_front_clone(tor_uid, tor_gid, www_uid, www_gid)
    if mode == "master-hijack":
        return run_master_hijack(tor_uid, tor_gid, www_uid, www_gid)

    print(f"ERROR: unsupported ROGUE_MODE={mode!r} (expected 'front-clone' or 'master-hijack')", file=sys.stderr, flush=True)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
