#!/usr/bin/env python3
"""Least-privilege Tor ControlPort proxy for EndGame nginx workers (H7 / N13 / L-1).

Allows `www-data` to issue ONLY `CLOSECIRCUIT <uint32>` over a Unix domain socket
(`/run/onion/closecircuit.sock`, mode 0660 root:www-data). `www-data` never receives
`tor-public.authcookie` and cannot execute GETINFO, SETCONF, SIGNAL, or ADD_ONION.

Uses a bounded ThreadPoolExecutor, SAFECOOKIE authentication (never transmitting raw
cookie bytes), and a single persistent authenticated Tor control connection with
automatic reconnect.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import grp
import hashlib
import hmac
import os
import re
import secrets
import socket
import sys
import threading
import time
from pathlib import Path

SOCK_PATH = Path(os.environ.get("CLOSE_PROXY_SOCK", "/run/onion/closecircuit.sock"))
AUTH_COOKIE = Path(os.environ.get("TOR_PUBLIC_AUTHCOOKIE", "/run/onion/tor-auth/tor-public.authcookie"))
TOR_HOST = os.environ.get("TOR_CONTROL_HOST", "127.0.0.1")
TOR_PORT = int(os.environ.get("TOR_CONTROL_PORT", "9051"))
MAX_WORKERS = max(4, min(64, int(os.environ.get("CLOSE_PROXY_WORKERS", "16"))))

_CLOSE_RE = re.compile(rb"^CLOSECIRCUIT ([1-9][0-9]{0,9})\r?\n$")
_CHALLENGE_RE = re.compile(
    rb"^250 AUTHCHALLENGE SERVERHASH=([0-9A-Fa-f]{64}) SERVERNONCE=([0-9A-Fa-f]{64})\r?\n$"
)
_MAX_CID = 0xFFFFFFFF

_SERVER_HMAC_KEY = b"Tor safe cookie authentication server-to-controller hash"
_CLIENT_HMAC_KEY = b"Tor safe cookie authentication controller-to-server hash"


class _TorControlClient:
    """Thread-safe persistent Tor ControlPort client using SAFECOOKIE auth (L-1)."""

    def __init__(self, host: str, port: int, cookie_path: Path) -> None:
        self._host = host
        self._port = port
        self._cookie_path = cookie_path
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._fh = None

    def _close_unlocked(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _read_cookie_safe(self) -> bytes | None:
        """Read 32-byte Tor auth cookie without following symlinks or blocking on FIFOs."""
        import stat as _stat

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
        try:
            fd = os.open(str(self._cookie_path), flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not _stat.S_ISREG(st.st_mode) or st.st_size != 32:
                return None
            return os.read(fd, 64)
        except OSError:
            return None
        finally:
            os.close(fd)

    def _connect_unlocked(self) -> bytes | None:
        self._close_unlocked()
        cookie = self._read_cookie_safe()
        if cookie is None:
            return b"500 AUTH_UNAVAILABLE\r\n"
        if len(cookie) != 32:
            return b"500 AUTH_INVALID\r\n"

        try:
            sock = socket.create_connection((self._host, self._port), timeout=2.0)
            sock.settimeout(2.0)
            fh = sock.makefile("rwb", buffering=0)
            client_nonce = secrets.token_bytes(32)
            fh.write(f"AUTHCHALLENGE SAFECOOKIE {client_nonce.hex().upper()}\r\n".encode("ascii"))
            ch_line = fh.readline()
            m = _CHALLENGE_RE.fullmatch(ch_line)
            if not m:
                sock.close()
                return b"500 AUTH_CHALLENGE_FAILED\r\n"
            server_hash = bytes.fromhex(m.group(1).decode("ascii"))
            server_nonce = bytes.fromhex(m.group(2).decode("ascii"))
            expected_server = hmac.new(
                _SERVER_HMAC_KEY, cookie + client_nonce + server_nonce, hashlib.sha256
            ).digest()
            if not hmac.compare_digest(server_hash, expected_server):
                sock.close()
                return b"500 AUTH_SERVER_MISMATCH\r\n"
            client_hash = hmac.new(
                _CLIENT_HMAC_KEY, cookie + client_nonce + server_nonce, hashlib.sha256
            ).digest()
            fh.write(f"AUTHENTICATE {client_hash.hex().upper()}\r\n".encode("ascii"))
            auth_resp = fh.readline()
            if not auth_resp.startswith(b"250"):
                sock.close()
                return b"500 AUTH_FAILED\r\n"
            self._sock = sock
            self._fh = fh
            return None
        except OSError:
            self._close_unlocked()
            return b"500 TOR_UNAVAILABLE\r\n"

    def close_circuit(self, cid: int) -> bytes:
        cmd = f"CLOSECIRCUIT {cid}\r\n".encode("ascii")
        with self._lock:
            for _attempt in range(2):
                if self._fh is None:
                    err = self._connect_unlocked()
                    if err is not None:
                        return err
                try:
                    assert self._fh is not None
                    self._fh.write(cmd)
                    resp = self._fh.readline()
                    if not resp:
                        self._close_unlocked()
                        continue
                    if resp.startswith(b"250"):
                        return b"250 OK\r\n"
                    return b"552 CLOSE_FAILED\r\n"
                except OSError:
                    self._close_unlocked()
            return b"500 TOR_UNAVAILABLE\r\n"


_TOR_CLIENT = _TorControlClient(TOR_HOST, TOR_PORT, AUTH_COOKIE)


def _handle_client(conn: socket.socket) -> None:
    try:
        conn.settimeout(2.0)
        buf = b""
        while b"\n" not in buf and len(buf) < 64:
            chunk = conn.recv(64 - len(buf))
            if not chunk:
                break
            buf += chunk
        m = _CLOSE_RE.fullmatch(buf)
        if not m:
            conn.sendall(b"510 COMMAND_DENIED\r\n")
            return
        cid = int(m.group(1))
        if cid < 1 or cid > _MAX_CID:
            conn.sendall(b"512 INVALID_CIRCUIT_ID\r\n")
            return
        conn.sendall(_TOR_CLIENT.close_circuit(cid))
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> int:
    SOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    if SOCK_PATH.exists() or SOCK_PATH.is_symlink():
        SOCK_PATH.unlink()

    www_gid = grp.getgrnam("www-data").gr_gid
    old_umask = os.umask(0o177)
    try:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(SOCK_PATH))
        os.chown(SOCK_PATH, 0, www_gid)
        os.chmod(SOCK_PATH, 0o660)
        srv.listen(128)
    finally:
        os.umask(old_umask)

    pending_sem = threading.BoundedSemaphore(MAX_WORKERS * 2)
    overloaded_drops = 0

    def _run_and_release(c: socket.socket) -> None:
        try:
            _handle_client(c)
        finally:
            pending_sem.release()

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                time.sleep(0.05)
                continue
            if not pending_sem.acquire(blocking=False):
                overloaded_drops += 1
                if overloaded_drops == 1 or overloaded_drops % 50 == 0:
                    print(
                        f"tor-close-proxy: overloaded queue, total_dropped={overloaded_drops}",
                        file=sys.stderr,
                        flush=True,
                    )
                try:
                    conn.sendall(b"503 OVERLOADED\r\n")
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            try:
                pool.submit(_run_and_release, conn)
            except Exception:
                pending_sem.release()
                try:
                    conn.close()
                except OSError:
                    pass
                time.sleep(0.05)


if __name__ == "__main__":
    sys.exit(main())
