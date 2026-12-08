#!/usr/bin/env python3
"""Integration check for Task 11: EndGame on the front (`front` target) and `fetch_past_captcha`."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
POC_DIR = REPO_ROOT / "poc"
COMPOSE_FILE = POC_DIR / "compose.yaml"
MARKERS_FILE = POC_DIR / "endgame" / "markers.txt"

STARTUP_TIMEOUT_S = 120
TOR_BOOTSTRAP_TIMEOUT_S = 180
ONION_FETCH_TIMEOUT_S = 120

FRONT_ENV = {**os.environ, "FRONT_TARGET": "front"}


def run(
    cmd: list[str],
    *,
    cwd: Path = REPO_ROOT,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env if env is not None else FRONT_ENV,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def service_exec(
    service: str,
    cmd: list[str],
    *,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            service,
            *cmd,
        ],
        timeout=timeout,
    )


def fail(reason: str) -> int:
    print(f"FAIL check_endgame_front: {reason}")
    return 1


def load_markers() -> dict[str, str]:
    markers: dict[str, str] = {}
    for line in MARKERS_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        markers[k.strip()] = v.strip()
    return markers


def parse_secrets_conf(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def wait_front_ready(service: str, timeout_s: int = STARTUP_TIMEOUT_S) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        st = service_exec(service, ["supervisorctl", "status"], timeout=15)
        hn = service_exec(service, ["cat", "/run/onion/instance/hostname"], timeout=15)
        sc = service_exec(service, ["test", "-f", "/run/onion/endgame/secrets.conf"], timeout=15)
        ah = service_exec(service, ["cat", "/run/onion/endgame/allowed_hosts.txt"], timeout=15)
        hostname = hn.stdout.strip()
        if (
            st.returncode in (0, 3)
            and hn.returncode == 0
            and hostname.endswith(".onion")
            and sc.returncode == 0
            and ah.returncode == 0
            and hostname in ah.stdout
        ):
            states = {
                line.split()[0]: line.split()[1]
                for line in st.stdout.splitlines()
                if len(line.split()) >= 2
            }
            required = ("tor-public", "tor-admin", "sshd", "nginx", "health", "activate", "selfcheck", "endgame-helper")
            if all(states.get(p) == "RUNNING" for p in required):
                return True, ""
            last_err = f"{service} supervisor={states}"
        else:
            last_err = (
                f"{service} supervisorctl rc={st.returncode}; hn={hostname!r}; "
                f"secrets rc={sc.returncode}; allowed_hosts={ah.stdout.strip()!r}"
            )
        time.sleep(2)
    return False, last_err


def find_or_start_via_client() -> tuple[str, bool, str]:
    """Return (container_or_service_name, created_by_us, error)."""
    # Reuse running `reader` compose service if available.
    reader_cid = run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "-q", "reader"],
        timeout=15,
    )
    if reader_cid.returncode == 0 and reader_cid.stdout.strip():
        state = run(
            ["docker", "inspect", "-f", "{{.State.Running}}", reader_cid.stdout.strip()],
            timeout=15,
        )
        if state.returncode == 0 and state.stdout.strip() == "true":
            return "reader", False, ""

    # Start a throwaway poc-base Tor client on poc_tornet.
    client_name = f"poc-endgame-check-{os.getpid()}"
    tor_cmd = (
        "cat > /tmp/torrc <<'EOF'\n"
        "%include /etc/poc/tornet/client.conf\n"
        "DataDirectory /var/lib/tor\n"
        "User debian-tor\n"
        "SocksPort 127.0.0.1:9050\n"
        "ControlPort 127.0.0.1:9051\n"
        "CookieAuthentication 1\n"
        "Log notice stdout\n"
        "EOF\n"
        "exec tor -f /tmp/torrc\n"
    )
    start_res = run(
        [
            "docker",
            "run",
            "-d",
            "--pull=never",
            "--name",
            client_name,
            "--network",
            "poc_tornet",
            "-v",
            "poc_tornet-conf:/etc/poc/tornet:ro",
            "poc-base",
            "sh",
            "-c",
            tor_cmd,
        ],
        timeout=60,
    )
    if start_res.returncode != 0:
        return "", False, f"failed to start throwaway Tor client: {(start_res.stderr or start_res.stdout).strip()}"

    deadline = time.monotonic() + TOR_BOOTSTRAP_TIMEOUT_S
    last_logs = ""
    while time.monotonic() < deadline:
        logs = run(["docker", "logs", client_name], timeout=15)
        last_logs = (logs.stdout + "\n" + logs.stderr).strip()
        if "Bootstrapped 100%" in last_logs:
            return client_name, True, ""
        st = run(["docker", "inspect", "-f", "{{.State.Running}}", client_name], timeout=15)
        if st.returncode != 0 or st.stdout.strip() != "true":
            run(["docker", "rm", "-f", client_name], timeout=30)
            return "", False, f"throwaway Tor client exited early: {last_logs[-500:]}"
        time.sleep(2)

    run(["docker", "rm", "-f", client_name], timeout=30)
    return "", False, f"throwaway Tor client did not bootstrap within {TOR_BOOTSTRAP_TIMEOUT_S}s"


def fetch_raw_over_tor(via: str, onion_addr: str, path: str = "/", timeout_s: int = ONION_FETCH_TIMEOUT_S) -> tuple[str | None, str]:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    url = f"http://{onion_addr}{path}"
    attempt = 0
    while time.monotonic() < deadline:
        attempt += 1
        socks_proxy = f"socks5h://u{attempt}:p@127.0.0.1:9050"
        curl_cmd = [
            "curl",
            "-sS",
            "--max-time",
            "30",
            "--proxy",
            socks_proxy,
            "-A",
            "Mozilla/5.0",
            url,
        ]
        # Check if `via` is a direct container name or compose service.
        inspect = run(["docker", "inspect", "-f", "{{.State.Running}}", via], timeout=10)
        if inspect.returncode == 0 and inspect.stdout.strip() == "true":
            res = run(["docker", "exec", via, *curl_cmd], timeout=45)
        else:
            res = service_exec(via, curl_cmd, timeout=45)
        if res.returncode == 0 and res.stdout:
            return res.stdout, ""
        last_err = f"attempt {attempt} rc={res.returncode}: {(res.stderr or res.stdout).strip()}"
        time.sleep(3)
    return None, last_err


def main() -> int:
    # Ensure poc/scenarios is importable.
    sys.path.insert(0, str(POC_DIR))
    try:
        from scenarios.endgame_cookie import fetch_past_captcha
    except Exception as exc:
        return fail(f"cannot import scenarios.endgame_cookie.fetch_past_captcha: {exc}")

    markers = load_markers()
    queue_marker = markers.get("queue", "")
    captcha_marker = markers.get("captcha", "")
    if not queue_marker or not captcha_marker:
        return fail(f"missing queue/captcha markers in {MARKERS_FILE}: {markers!r}")

    # Verify poc-front image exists before trying compose up.
    img_chk = run(["docker", "image", "inspect", "poc-front"], timeout=15)
    if img_chk.returncode != 0:
        return fail("poc-front image does not exist (build with `bash poc/bin/build.sh front1`)")

    # Bring up tornet (idempotently), front1, and front2 with FRONT_TARGET=front.
    up_tornet = run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "up",
            "-d",
            "tornet-init",
            "auth1",
            "auth2",
            "auth3",
            "relay",
        ],
        timeout=180,
    )
    if up_tornet.returncode != 0:
        return fail(f"failed to bring up tornet: {(up_tornet.stderr or up_tornet.stdout).strip()}")

    up_fronts = run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "up",
            "-d",
            "--force-recreate",
            "front1",
            "front2",
        ],
        timeout=180,
    )
    if up_fronts.returncode != 0:
        return fail(f"failed to bring up front1/front2: {(up_fronts.stderr or up_fronts.stdout).strip()}")

    for svc in ("front1", "front2"):
        ok, err = wait_front_ready(svc)
        if not ok:
            return fail(f"{svc} did not become ready: {err}")

    via_name, created_via, via_err = find_or_start_via_client()
    if via_err:
        return fail(via_err)

    try:
        # (a) Fetching `/` via Tor from front1's instance address returns queue or captcha marker.
        f1_hn_res = service_exec("front1", ["cat", "/run/onion/instance/hostname"], timeout=15)
        if f1_hn_res.returncode != 0 or not f1_hn_res.stdout.strip().endswith(".onion"):
            return fail(f"(a) could not read front1 hostname: {f1_hn_res.stdout!r}")
        front1_addr = f1_hn_res.stdout.strip()

        body, fetch_err = fetch_raw_over_tor(via_name, front1_addr, "/")
        if body is None:
            return fail(f"(a) failed to fetch http://{front1_addr}/ over Tor: {fetch_err}")
        if queue_marker not in body and captcha_marker not in body:
            return fail(
                f"(a) response from http://{front1_addr}/ contained neither queue nor captcha marker; "
                f"snippet={body[:300]!r}"
            )

        # (b) KEY in /run/onion/endgame/secrets.conf differs between front1 and front2,
        #     and changes on front1 after docker restart front1.
        for svc in ("front1", "front2"):
            perm = service_exec(svc, ["stat", "-c", "%a", "/run/onion/endgame/secrets.conf"], timeout=15)
            if perm.returncode != 0 or perm.stdout.strip() != "600":
                return fail(f"(b) {svc} secrets.conf expected mode 600, got rc={perm.returncode} out={perm.stdout!r}")

        f1_sec_res = service_exec("front1", ["cat", "/run/onion/endgame/secrets.conf"], timeout=15)
        f2_sec_res = service_exec("front2", ["cat", "/run/onion/endgame/secrets.conf"], timeout=15)
        if f1_sec_res.returncode != 0 or f2_sec_res.returncode != 0:
            return fail("(b) could not read secrets.conf from front1/front2")
        f1_sec = parse_secrets_conf(f1_sec_res.stdout)
        f2_sec = parse_secrets_conf(f2_sec_res.stdout)
        if not f1_sec.get("KEY") or not f2_sec.get("KEY"):
            return fail(f"(b) missing KEY in secrets.conf: front1={f1_sec!r} front2={f2_sec!r}")
        if f1_sec["KEY"] == f2_sec["KEY"]:
            return fail(f"(b) front1 and front2 share identical KEY: {f1_sec['KEY']!r}")

        f1_cid_res = run(["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "-q", "front1"], timeout=15)
        f1_cid = f1_cid_res.stdout.strip()
        if f1_cid_res.returncode != 0 or not f1_cid:
            return fail(f"(b) could not resolve front1 container ID: {f1_cid_res.stderr.strip()}")

        restart_res = run(["docker", "restart", f1_cid], timeout=90)
        if restart_res.returncode != 0:
            return fail(f"(b) docker restart front1 failed: {(restart_res.stderr or restart_res.stdout).strip()}")

        ok, err = wait_front_ready("front1")
        if not ok:
            return fail(f"(b) front1 did not recover after restart: {err}")

        f1_sec_after_res = service_exec("front1", ["cat", "/run/onion/endgame/secrets.conf"], timeout=15)
        if f1_sec_after_res.returncode != 0:
            return fail("(b) could not read front1 secrets.conf after restart")
        f1_sec_after = parse_secrets_conf(f1_sec_after_res.stdout)
        if not f1_sec_after.get("KEY"):
            return fail(f"(b) missing KEY on front1 after restart: {f1_sec_after!r}")
        if f1_sec_after["KEY"] == f1_sec["KEY"]:
            return fail(f"(b) front1 KEY did not change after restart: {f1_sec_after['KEY']!r}")

        # (c) docker compose run -e ENDGAME_FILTER=off front1 exits 1 with refusal message.
        refuse_res = run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "run",
                "--rm",
                "--no-deps",
                "-e",
                "ENDGAME_FILTER=off",
                "front1",
            ],
            timeout=60,
        )
        combined_out = (refuse_res.stdout + "\n" + refuse_res.stderr).strip()
        if refuse_res.returncode != 1:
            return fail(f"(c) expected exit 1 for ENDGAME_FILTER=off in front image, got {refuse_res.returncode}: {combined_out!r}")
        if "ENDGAME_FILTER=off refused in front image" not in combined_out:
            return fail(f"(c) refusal message missing from output: {combined_out!r}")

        # (d) fetch_past_captcha(front1_addr, "/", via=...) returns placeholder site index HTML.
        f1_hn_after_res = service_exec("front1", ["cat", "/run/onion/instance/hostname"], timeout=15)
        if f1_hn_after_res.returncode != 0 or not f1_hn_after_res.stdout.strip().endswith(".onion"):
            return fail(f"(d) could not read front1 hostname after restart: {f1_hn_after_res.stdout!r}")
        front1_addr_after = f1_hn_after_res.stdout.strip()

        site_bytes: bytes | None = None
        last_bypass_err = ""
        deadline = time.monotonic() + ONION_FETCH_TIMEOUT_S
        while time.monotonic() < deadline:
            try:
                site_bytes = fetch_past_captcha(front1_addr_after, "/", via=via_name)
                break
            except Exception as exc:
                last_bypass_err = str(exc)
                time.sleep(3)

        if site_bytes is None:
            return fail(f"(d) fetch_past_captcha failed for {front1_addr_after}: {last_bypass_err}")

        site_text = site_bytes.decode("utf-8", errors="replace")
        if queue_marker in site_text or captcha_marker in site_text:
            return fail(f"(d) fetch_past_captcha still returned queue/captcha page: {site_text[:300]!r}")
        if "placeholder" not in site_text.lower() or "<html" not in site_text.lower():
            return fail(f"(d) fetch_past_captcha did not return placeholder site HTML: {site_text[:300]!r}")

        # (e) docker run --rm --pull=never --network none poc-front grep -r X-Poc-Test-Pass /etc/nginx finds nothing.
        grep_res = run(
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "poc-front",
                "grep",
                "-r",
                "X-Poc-Test-Pass",
                "/etc/nginx",
            ],
            timeout=30,
        )
        if grep_res.returncode == 0 or grep_res.stdout.strip():
            return fail(
                f"(e) unexpected X-Poc-Test-Pass found in poc-front /etc/nginx: "
                f"rc={grep_res.returncode} out={grep_res.stdout!r}"
            )
    finally:
        if created_via and via_name:
            run(["docker", "rm", "-f", via_name], timeout=30)

    print("PASS check_endgame_front")
    return 0


if __name__ == "__main__":
    sys.exit(main())
