#!/usr/bin/env python3
"""Verify the live public-Tor PoC (`poc-live`): bridge-only Tor + live EndGame HTTP fetch."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

LIVE_DIR = Path(__file__).resolve().parent
COMPOSE_FILE = LIVE_DIR / "compose.yaml"
TOR_SERVICES: tuple[tuple[str, int], ...] = (
    ("front1", 9051),
    ("front1", 9152),
    ("front2", 9051),
    ("front2", 9152),
    ("front3", 9051),
    ("front3", 9152),
    ("front4", 9051),
    ("front4", 9152),
    ("balancer", 9051),
    ("op-admin", 9051),
    ("reader", 9059),
)


def _dexec(service: str, cmd: list[str], *, timeout: float = 60.0) -> bytes:
    proc = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", service, *cmd],
        capture_output=True,
        check=True,
        timeout=timeout,
    )
    return proc.stdout


def check_bridges_enforced() -> dict[str, str]:
    """Verify via Tor control port that EVERY Tor daemon in poc-live has UseBridges=1."""
    results: dict[str, str] = {}
    for svc, port in TOR_SERVICES:
        out = _dexec(
            svc,
            [
                "python3", "-c",
                f"from stem.control import Controller; c=Controller.from_port('127.0.0.1', {port}); c.authenticate(); "
                "print(c.get_conf('UseBridges'), c.get_info('status/bootstrap-phase'))",
            ],
            timeout=25,
        ).decode("utf-8", errors="replace").strip()
        if not out.startswith("1 "):
            raise RuntimeError(f"BRIDGE CHECK FAILED on {svc}:{port}: {out!r}")
        results[f"{svc}:{port}"] = out
    return results


def check_no_clearnet_egress() -> dict[str, object]:
    """Verify non-Tor processes on `live-net` CANNOT reach clearnet over TCP, UDP, DNS, or IPv6 (N10 / L-10)."""
    probe = r"""
import json, socket

res = {}
# 1. IPv4 TCP clearnet
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3.0)
try:
    s.connect(("1.1.1.1", 443))
    res["tcp_v4"] = "LEAKED"
except OSError as e:
    res["tcp_v4"] = f"BLOCKED:{e.errno}"
finally:
    s.close()

# 2. IPv4 UDP clearnet (DNS port 53)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(2.0)
try:
    u.connect(("1.1.1.1", 53))
    u.send(b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")
    u.recv(512)
    res["udp_v4"] = "LEAKED"
except OSError as e:
    res["udp_v4"] = f"BLOCKED:{e.errno}"
finally:
    u.close()

# 3. System DNS resolution (guards against Docker embedded resolver CVE-2024-29018)
try:
    infos = socket.getaddrinfo("example.com", 80)
    res["dns"] = f"LEAKED:{infos[0][4][0]}"
except OSError as e:
    res["dns"] = f"BLOCKED:{e.errno}"

# 4. IPv6 TCP clearnet
try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s6.settimeout(2.0)
    try:
        s6.connect(("2606:4700:4700::1111", 443))
        res["tcp_v6"] = "LEAKED"
    except OSError as e:
        res["tcp_v6"] = f"BLOCKED:{e.errno}"
    finally:
        s6.close()
except OSError as e:
    res["tcp_v6"] = f"BLOCKED:{e.errno}"

print(json.dumps(res, sort_keys=True))
"""
    results: dict[str, dict[str, str]] = {}
    for svc in ("front1", "balancer", "reader"):
        raw = _dexec(svc, ["python3", "-c", probe], timeout=25).decode("utf-8", errors="replace").strip()
        parsed = json.loads(raw)
        for kind, val in parsed.items():
            if not str(val).startswith("BLOCKED:"):
                raise RuntimeError(f"CLEARNET EGRESS CHECK FAILED on {svc} ({kind}): {parsed!r}")
        results[svc] = parsed
    return {"all_clearnet_blocked": True, "front1_clearnet_blocked": True, "containers": results}


def check_vanguards_bandguards() -> dict[str, object]:
    """Verify vanguards is RUNNING on front1 with bandguards enabled and narrow Tor 0.4.9 patch applied (L-10)."""
    st = _dexec(
        "front1",
        ["supervisorctl", "-c", "/run/onion/supervisord.conf", "status", "vanguards"],
        timeout=20,
    ).decode("utf-8", errors="replace").strip()
    if "RUNNING" not in st:
        raise RuntimeError(f"vanguards is not RUNNING on front1: {st!r}")
    cfg = _dexec("front1", ["cat", "/etc/poc/front/vanguards.conf"], timeout=15).decode("utf-8", errors="replace")
    if "enable_bandguards = False" in cfg or "enable_bandguards=False" in cfg:
        raise RuntimeError("bandguards is disabled in front1 vanguards.conf")
    bg = _dexec("front1", ["cat", "/opt/vanguards/vanguards/bandguards.py"], timeout=15).decode("utf-8", errors="replace")
    if "Tor 0.4.9 HSSR_JOINED race" not in bg or "_hssr_joined_exempted" not in bg:
        raise RuntimeError("narrow HSSR_JOINED bandguards patch missing in front1")
    return {"vanguards_running": True, "bandguards_enabled": True, "narrow_patch_present": True}


def fetch_live_endgame_queue(master_addr: str, timeout_s: float = 180.0) -> dict[str, object]:
    """Fetch http://<master_addr>/ over real public Tor via `reader`, confirm EndGame queue & headers,
    and verify full Queue -> Refresh -> CAPTCHA progression (N19)."""
    import re as _re

    deadline = time.monotonic() + timeout_s
    last_err = ""
    ua = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
    sock = "verify1:p1@127.0.0.1:9050"
    while time.monotonic() < deadline:
        proc = subprocess.run(
            [
                "docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", "reader",
                "curl", "-sS", "-i", "--max-time", "45",
                "-A", ua,
                "--socks5-hostname", sock,
                f"http://{master_addr}/",
            ],
            capture_output=True,
            check=False,
            timeout=60,
        )
        raw = proc.stdout.decode("utf-8", errors="replace")
        if proc.returncode == 0 and "200 OK" in raw and "dcap=" in raw and "Refresh:" in raw:
            headers_block = raw.split("\r\n\r\n", 1)[0]
            if "ETag:" in headers_block or "Last-Modified:" in headers_block:
                raise RuntimeError(f"ETag or Last-Modified header leaked: {headers_block}")
            m_ref = _re.search(r"Refresh:\s*(\d+)", headers_block)
            m_ck = _re.search(r"Set-Cookie:\s*dcap=([^;\r\n]+)", headers_block)
            captcha_ok = False
            if m_ref and m_ck:
                time.sleep(int(m_ref.group(1)) + 1)
                p2 = subprocess.run(
                    [
                        "docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", "reader",
                        "curl", "-sS", "-i", "--max-time", "45",
                        "-A", ua,
                        "-H", f"Cookie: dcap={m_ck.group(1)}",
                        "-H", f"Referer: http://{master_addr}/",
                        "--socks5-hostname", sock,
                        f"http://{master_addr}/",
                    ],
                    capture_output=True,
                    check=False,
                    timeout=60,
                )
                raw2 = p2.stdout.decode("utf-8", errors="replace")
                captcha_ok = p2.returncode == 0 and "200 OK" in raw2 and 'class="ddos_form' in raw2
            if not captcha_ok:
                raise RuntimeError("Queue succeeded, but CAPTCHA form failed to load after Refresh")
            return {
                "ok": True,
                "master_url": f"http://{master_addr}/",
                "status_200": True,
                "has_dcap_cookie": True,
                "has_refresh_header": True,
                "captcha_form_loaded": True,
                "etag_stripped": True,
                "last_modified_stripped": True,
            }
        last_err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()[:200]
        time.sleep(8)
    raise RuntimeError(f"live public-Tor fetch of http://{master_addr}/ did not succeed within {timeout_s}s: {last_err}")


def wait_reader_bootstrapped(timeout_s: float = 180.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        out = _dexec(
            "reader",
            [
                "python3", "-c",
                "from stem.control import Controller; c=Controller.from_port('127.0.0.1', 9059); c.authenticate(); print(c.get_info('status/bootstrap-phase'))",
            ],
            timeout=25,
        ).decode("utf-8", errors="replace").strip()
        if "PROGRESS=100" in out:
            return
        time.sleep(4)
    raise RuntimeError(f"reader Tor did not reach 100% bootstrap within {timeout_s}s")


def main() -> int:
    egress = check_no_clearnet_egress()
    vanguards = check_vanguards_bandguards()
    bridges = check_bridges_enforced()
    wait_reader_bootstrapped()
    master = _dexec("front1", ["cat", "/var/lib/poc/master_address"], timeout=20).decode("utf-8").strip().lower()
    fetch = fetch_live_endgame_queue(master)
    print(
        json.dumps(
            {
                "egress_isolation": egress,
                "vanguards": vanguards,
                "bridges_verified": len(bridges),
                "live_fetch": fetch,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
