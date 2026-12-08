"""Host-side stdlib-only helper to mint EndGame `dcap` cookies and fetch past the captcha."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
POC_DIR = REPO_ROOT / "poc"
COMPOSE_FILE = POC_DIR / "compose.yaml"
MARKERS_FILE = POC_DIR / "endgame" / "markers.txt"

FRONT_SERVICES = ("front1", "front2", "front3", "front4")

# Executed inside `via` (poc-base image, which ships python3-cryptography + curl).
# Reads JSON payload from stdin so secrets never appear in CLI args or process listings.
_IN_CONTAINER_MINT_AND_FETCH = r"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

req = json.loads(sys.stdin.read())
key = req["key"]
salt = req["salt"]
master_key_hex = req.get("master_key") or ""
url = req["url"]
proxy = req["proxy"]
timeout = int(req.get("timeout", 45))

if master_key_hex and len(master_key_hex) == 64:
    master_key = bytes.fromhex(master_key_hex)
else:
    master_key = hashlib.pbkdf2_hmac(
        "sha256",
        key.encode("ascii"),
        salt.encode("ascii"),
        2_000_000,
        dklen=32,
    )

salt_bytes = salt.encode("ascii")
if len(salt_bytes) != 8:
    raise SystemExit(f"invalid salt length: {len(salt_bytes)}")

cookie_token = os.urandom(32)
derived_key = hmac.new(master_key, cookie_token, hashlib.sha256).digest()
aes_key = hashlib.sha256(derived_key + salt_bytes).digest()
iv = hashlib.sha256(aes_key + derived_key + salt_bytes).digest()[:12]
plaintext = f"{secrets.token_hex(8)}|captcha_solved|{int(time.time())}|no_proxy|000000|0".encode("ascii")
ct_and_tag = AESGCM(aes_key).encrypt(iv, plaintext, associated_data=None)
dcap = base64.b64encode(cookie_token + ct_and_tag).decode("ascii")

# Pass sensitive Cookie header via curl config on stdin (-K -) so it stays out of argv.
curl_cfg = (
    f'header = "User-Agent: Mozilla/5.0"\n'
    f'header = "Cookie: dcap={dcap}"\n'
)
marker = b"\n__POC_HTTP_STATUS__:"
proc = subprocess.run(
    [
        "curl",
        "-sS",
        "--max-time",
        str(timeout),
        "--proxy",
        proxy,
        "-K",
        "-",
        "-w",
        "\n__POC_HTTP_STATUS__:%{http_code}",
        url,
    ],
    input=curl_cfg.encode("ascii"),
    capture_output=True,
    check=False,
)
if proc.returncode != 0:
    print(json.dumps({
        "ok": False,
        "rc": proc.returncode,
        "stderr": proc.stderr.decode("utf-8", errors="replace").strip(),
    }))
    raise SystemExit(0)

out = proc.stdout
idx = out.rfind(marker)
if idx == -1:
    print(json.dumps({"ok": False, "rc": -1, "stderr": "missing status trailer"}))
    raise SystemExit(0)

body = out[:idx]
status_str = out[idx + len(marker):].decode("ascii", errors="replace").strip()
try:
    status = int(status_str)
except ValueError:
    status = 0

print(json.dumps({
    "ok": True,
    "status": status,
    "body_b64": base64.b64encode(body).decode("ascii"),
}))
"""


def _run(
    cmd: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _load_markers() -> tuple[bytes, bytes]:
    queue_m = b""
    captcha_m = b""
    for raw in MARKERS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        if k.strip() == "queue":
            queue_m = v.strip().encode("utf-8")
        elif k.strip() == "captcha":
            captcha_m = v.strip().encode("utf-8")
    return queue_m, captcha_m


def _parse_secrets_conf(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        parsed[k.strip()] = v.strip()
    return parsed


def _exec_in_via(via: str, cmd: list[str], *, input_text: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    # Support both standalone container names and docker compose service names.
    inspect = _run(["docker", "inspect", "-f", "{{.State.Running}}", via], timeout=10)
    if inspect.returncode == 0 and inspect.stdout.strip() == "true":
        return _run(["docker", "exec", "-i", via, *cmd], input_text=input_text, timeout=timeout)
    return _run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", via, *cmd],
        input_text=input_text,
        timeout=timeout,
    )


def _discover_running_fronts() -> list[dict[str, str]]:
    fronts: list[dict[str, str]] = []
    for svc in FRONT_SERVICES:
        cid_res = _run(
            ["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "-q", svc],
            timeout=15,
        )
        cid = cid_res.stdout.strip()
        if cid_res.returncode != 0 or not cid:
            continue
        running = _run(["docker", "inspect", "-f", "{{.State.Running}}", cid], timeout=10)
        if running.returncode != 0 or running.stdout.strip() != "true":
            continue
        hn_res = _run(["docker", "exec", cid, "cat", "/run/onion/instance/hostname"], timeout=15)
        sec_res = _run(["docker", "exec", cid, "cat", "/run/onion/endgame/secrets.conf"], timeout=15)
        if sec_res.returncode != 0:
            continue
        sec = _parse_secrets_conf(sec_res.stdout)
        if not sec.get("KEY") or not sec.get("SALT"):
            continue
        fronts.append(
            {
                "service": svc,
                "cid": cid,
                "hostname": hn_res.stdout.strip().lower() if hn_res.returncode == 0 else "",
                "key": sec["KEY"],
                "salt": sec["SALT"],
                "master_key": sec.get("MASTER_KEY", ""),
            }
        )
    return fronts


def _normalize_onion(addr: str) -> str:
    clean = addr.strip().lower()
    if clean.startswith("http://"):
        clean = clean[len("http://"):]
    elif clean.startswith("https://"):
        clean = clean[len("https://"):]
    clean = clean.split("/", 1)[0]
    if not clean.endswith(".onion"):
        clean = f"{clean}.onion"
    return clean


def fetch_past_captcha(front_or_master_addr: str, path: str, via: str = "reader") -> bytes:
    """Mint an EndGame `dcap` cookie from running front secrets and fetch `path` over Tor."""
    target_addr = _normalize_onion(front_or_master_addr)
    norm_path = path if path.startswith("/") else f"/{path}"
    url = f"http://{target_addr}{norm_path}"

    fronts = _discover_running_fronts()
    if not fronts:
        raise RuntimeError("no running front containers with /run/onion/endgame/secrets.conf found")

    matched = [f for f in fronts if f["hostname"] == target_addr]
    if matched:
        candidates = matched
        rounds = 2
    else:
        # Master Onionbalance address: try every running front's secrets across multiple circuits.
        candidates = fronts
        rounds = max(4, 16 // max(1, len(fronts)))

    queue_marker, captcha_marker = _load_markers()
    errors: list[str] = []
    attempt_num = 0

    for _round in range(rounds):
        for front in candidates:
            attempt_num += 1
            payload = {
                "key": front["key"],
                "salt": front["salt"],
                "master_key": front["master_key"],
                "url": url,
                "proxy": f"socks5h://eg{attempt_num}:p@127.0.0.1:9050",
                "timeout": 45,
            }
            res = _exec_in_via(
                via,
                ["python3", "-c", _IN_CONTAINER_MINT_AND_FETCH],
                input_text=json.dumps(payload),
                timeout=65,
            )
            if res.returncode != 0:
                errors.append(
                    f"{front['service']} exec rc={res.returncode}: {(res.stderr or res.stdout).strip()}"
                )
                continue
            try:
                data = json.loads(res.stdout.strip())
            except json.JSONDecodeError as exc:
                errors.append(f"{front['service']} invalid helper json: {exc}: {res.stdout[:200]!r}")
                continue
            if not data.get("ok"):
                errors.append(f"{front['service']} curl rc={data.get('rc')}: {data.get('stderr')}")
                continue

            status = int(data.get("status", 0))
            body = base64.b64decode(data.get("body_b64", ""))
            if status != 200:
                errors.append(f"{front['service']} HTTP {status}")
                continue
            if (queue_marker and queue_marker in body) or (captcha_marker and captcha_marker in body):
                errors.append(f"{front['service']} still returned queue/captcha page")
                continue
            return body

    raise RuntimeError(
        f"fetch_past_captcha({target_addr!r}, {norm_path!r}, via={via!r}) failed after "
        f"{attempt_num} attempts: {'; '.join(errors[-6:])}"
    )
