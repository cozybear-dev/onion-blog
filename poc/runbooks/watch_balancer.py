#!/usr/bin/env python3
"""Host-side runbook: monitor balancer SSH reachability and master descriptor republishing."""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import COMPOSE_FILE, FRONTS, dexec  # noqa: E402
from pocblog.thresholds import ADMIN_TIMEOUT_S_POC  # noqa: E402

_FETCH_REV_COUNTER_SCRIPT = r"""
import json
import queue
import re
import sys
import time
from stem.control import Controller, EventType
from pocblog.descriptors import intro_auth_keys

addr = sys.argv[1].strip().lower()
timeout_s = float(sys.argv[2])
addr_no_suffix = addr[:-6] if addr.endswith(".onion") else addr
rev_re = re.compile(r"^revision-counter\s+(\d+)\s*$", re.MULTILINE)

q = queue.Queue()

def on_content(ev):
    ev_addr = (getattr(ev, "address", None) or "").strip().lower()
    if ev_addr != addr_no_suffix:
        return
    desc = getattr(ev, "descriptor", None)
    if desc is not None:
        text = str(desc).strip()
        if len(text) >= 5:
            q.put(text)
            return
    lines = str(ev).splitlines()
    if len(lines) >= 2:
        body = lines[1:]
        if body and body[-1].strip() in (".", "OK"):
            body = body[:-1]
        text = "\n".join(body).strip()
        if len(text) >= 5:
            q.put(text)

with Controller.from_port(address="127.0.0.1", port=9051) as ctrl:
    ctrl.authenticate()
    ctrl.add_event_listener(on_content, EventType.HS_DESC_CONTENT)
    try:
        resp = ctrl.msg(f"HSFETCH {addr_no_suffix}")
        if not resp.is_ok():
            print(json.dumps({"ok": False, "error": f"HSFETCH failed: {resp}"}))
            sys.exit(0)
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                print(json.dumps({"ok": False, "error": "timeout"}))
                sys.exit(0)
            try:
                body = q.get(timeout=rem)
            except queue.Empty:
                print(json.dumps({"ok": False, "error": "timeout"}))
                sys.exit(0)
            m = rev_re.search(body)
            if m:
                try:
                    ikeys = sorted(intro_auth_keys(body, addr))
                except Exception:
                    ikeys = []
                print(json.dumps({"ok": True, "revision_counter": int(m.group(1)), "intro_keys": ikeys}))
                sys.exit(0)
    finally:
        try:
            ctrl.remove_event_listener(on_content)
        except Exception:
            pass
"""


def _normalize_onion(addr: str) -> str:
    clean = addr.strip().lower()
    if clean.startswith("http://"):
        clean = clean[len("http://") :]
    elif clean.startswith("https://"):
        clean = clean[len("https://") :]
    clean = clean.split("/", 1)[0]
    if clean and not clean.endswith(".onion"):
        clean = f"{clean}.onion"
    return clean


def _resolve_master_addr(explicit: str | None) -> str:
    if explicit:
        addr = _normalize_onion(explicit)
        if not addr.endswith(".onion") or len(addr) != 62:
            raise ValueError(f"invalid --master onion address: {explicit!r}")
        return addr

    for front in FRONTS:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "exec",
                "-T",
                front,
                "cat",
                "/var/lib/poc/master_address",
            ],
            capture_output=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            addr = _normalize_onion(proc.stdout.decode("utf-8", errors="replace"))
            if addr.endswith(".onion") and len(addr) == 62:
                return addr

    vault_out = dexec("op-vault", ["python3", "/opt/op/vault.py", "status"], timeout=30)
    vault_data = json.loads(vault_out.decode("utf-8"))
    addr = _normalize_onion(str(vault_data.get("master", "")))
    if not addr:
        raise RuntimeError("could not determine master .onion address from fronts or op-vault")
    return addr


def _check_admin_ssh(balancer: str, timeout_s: float) -> tuple[bool, str | None]:
    """Return `(reachable, boot_id_or_pid_token)` over SSH (H9 unexpected-reboot detection)."""
    connect_timeout = max(5, int(min(15, timeout_s)))
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "op-admin",
            "ssh",
            "-F",
            "/home/op/ssh/config",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            balancer,
            "get-boot-id",
        ],
        capture_output=True,
        timeout=connect_timeout + 10,
        check=False,
    )
    if proc.returncode != 0:
        return False, None
    token = proc.stdout.decode("utf-8", errors="replace").strip() or "ok"
    return True, token


def _in_planned_reboot_window() -> bool:
    """Return True if op-admin holds an active, unexpired planned_reboot marker (H9)."""
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "op-admin",
            "cat",
            "/home/op/state/planned_reboot",
        ],
        capture_output=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        return False
    raw = proc.stdout.decode("utf-8", errors="replace").strip()
    if not raw:
        return False
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return time.time() <= float(data.get("until", 0))
    except Exception:
        pass
    try:
        return time.time() <= float(raw)
    except ValueError:
        return False


def _fetch_descriptor_snapshot(master_addr: str, timeout_s: float = 12.0) -> tuple[int | None, set[str] | None]:
    try:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "exec",
                "-T",
                "op-admin",
                "python3",
                "-c",
                _FETCH_REV_COUNTER_SCRIPT,
                master_addr,
                str(timeout_s),
            ],
            capture_output=True,
            timeout=timeout_s + 15.0,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, None
    if proc.returncode != 0:
        return None, None
    lines = [ln.strip() for ln in proc.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    if not lines:
        return None, None
    try:
        parsed = json.loads(lines[-1])
    except json.JSONDecodeError:
        return None, None
    if not isinstance(parsed, dict) or not parsed.get("ok"):
        return None, None
    rev = parsed.get("revision_counter")
    ikeys = parsed.get("intro_keys")
    return (int(rev) if isinstance(rev, int) else None), (set(ikeys) if isinstance(ikeys, list) else None)


def _fetch_revision_counter(master_addr: str, timeout_s: float = 12.0) -> int | None:
    rev, _ = _fetch_descriptor_snapshot(master_addr, timeout_s=timeout_s)
    return rev


def _collect_known_front_intro_keys(timeout_s: float = 15.0) -> set[str]:
    """Collect known own/recent intro keys from reachable fronts over admin SSH (H9)."""
    known: set[str] = set()
    for front in FRONTS:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "exec",
                "-T",
                "op-admin",
                "ssh",
                "-F",
                "/home/op/ssh/config",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                front,
                "status",
            ],
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            continue
        try:
            outer = json.loads(proc.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        st = outer.get("health") if isinstance(outer, dict) and isinstance(outer.get("health"), dict) else outer
        if isinstance(st, dict):
            for field in ("own_intro_points", "recent_intro_points"):
                vals = st.get(field)
                if isinstance(vals, list):
                    known.update(str(k) for k in vals if k)
    return known


def _mark_compromised() -> None:
    dexec(
        "op-admin",
        [
            "sh",
            "-c",
            "mkdir -p /home/op/state && printf 'compromised\\n' > /home/op/state/balancer_status",
        ],
        timeout=20,
    )


def _measure_republish_interval(
    master_addr: str,
    *,
    samples: int,
    poll_s: float,
    timeout_s: float,
) -> int:
    """Observe consecutive strictly-increasing revision-counter updates and print JSON."""
    start = time.monotonic()
    deadline = start + timeout_s
    observations: list[dict[str, Any]] = []
    highest_rev: int | None = None

    # Need `samples + 2` distinct observations so we discard the first partial cycle
    # (obs[0] -> obs[1]) and compute `samples` complete intervals (obs[i] - obs[i-1] for i >= 2).
    target_obs = max(2, samples + 2)

    while time.monotonic() < deadline and len(observations) < target_obs:
        tick = time.monotonic()
        rev = _fetch_revision_counter(master_addr, timeout_s=min(10.0, max(5.0, poll_s + 3.0)))
        now = time.monotonic()
        if rev is not None and (highest_rev is None or rev > highest_rev):
            highest_rev = rev
            observations.append(
                {
                    "t": round(now - start, 3),
                    "monotonic": now,
                    "revision_counter": rev,
                }
            )
            if len(observations) >= target_obs:
                break
        rem_deadline = deadline - time.monotonic()
        if rem_deadline <= 0:
            break
        sleep_s = max(0.0, min(poll_s - (time.monotonic() - tick), rem_deadline))
        if sleep_s > 0:
            time.sleep(sleep_s)

    if len(observations) < 2:
        print(
            json.dumps(
                {
                    "error": "insufficient revision-counter changes observed",
                    "master": master_addr,
                    "observations": [
                        {"t": o["t"], "revision_counter": o["revision_counter"]} for o in observations
                    ],
                },
                sort_keys=True,
            ),
            file=sys.stderr,
            flush=True,
        )
        return 1

    if len(observations) >= 3:
        intervals = [
            round(observations[i]["monotonic"] - observations[i - 1]["monotonic"], 2)
            for i in range(2, len(observations))
        ]
    else:
        intervals = [round(observations[1]["monotonic"] - observations[0]["monotonic"], 2)]

    observed_s = round(float(statistics.median(intervals)), 2)
    republish_timeout_s = max(90, int(round(3.0 * observed_s)))

    payload = {
        "master": master_addr,
        "intervals_s": intervals,
        "observed_republish_s": observed_s,
        "max_interval_s": max(intervals),
        "republish_timeout_s": republish_timeout_s,
        "observations": [
            {"t": o["t"], "revision_counter": o["revision_counter"]} for o in observations
        ],
    }
    print(json.dumps(payload, sort_keys=True), flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Watch balancer SSH reachability and master descriptor republishing."
    )
    parser.add_argument(
        "--admin-timeout",
        type=float,
        default=float(ADMIN_TIMEOUT_S_POC),
        help=f"Seconds without SSH reachability before declaring LOSS (default: {ADMIN_TIMEOUT_S_POC}).",
    )
    parser.add_argument(
        "--republish-timeout",
        type=float,
        default=180.0,
        help="Seconds without a newer master descriptor revision-counter before declaring LOSS (default: 180).",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=300.0,
        help="Total watch duration in seconds; 0 means run until LOSS (default: 300).",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=15.0,
        help="Polling interval in seconds (default: 15).",
    )
    parser.add_argument(
        "--balancer",
        choices=["balancer", "balancer-b"],
        default="balancer",
        help="Target balancer host in op-admin ssh config (default: balancer).",
    )
    parser.add_argument(
        "--master",
        default=None,
        help="Explicit master .onion address (default: auto-detect from fronts/vault).",
    )
    parser.add_argument(
        "--measure-republish",
        action="store_true",
        help="Measure normal master descriptor revision-counter republish interval and print JSON.",
    )
    parser.add_argument(
        "--measure-samples",
        type=int,
        default=2,
        help="Number of complete republish intervals to measure in --measure-republish mode (default: 2).",
    )
    parser.add_argument(
        "--measure-poll",
        type=float,
        default=5.0,
        help="Poll interval in seconds in --measure-republish mode (default: 5).",
    )
    parser.add_argument(
        "--measure-timeout",
        type=float,
        default=180.0,
        help="Maximum seconds to wait in --measure-republish mode (default: 180).",
    )
    parser.add_argument(
        "--no-auto-latch",
        action="store_true",
        help="Alert and exit 3 on LOSS without automatically writing state/balancer_status=compromised (H9 human confirmation).",
    )
    parser.add_argument(
        "--verify-intros",
        action="store_true",
        help="Verify master descriptor intro points belong to known fronts (H9 hijack detection).",
    )
    args = parser.parse_args(argv)

    master_addr = _resolve_master_addr(args.master)

    if args.measure_republish:
        return _measure_republish_interval(
            master_addr,
            samples=max(1, args.measure_samples),
            poll_s=max(1.0, args.measure_poll),
            timeout_s=max(30.0, args.measure_timeout),
        )

    t0 = time.monotonic()
    last_admin_ok = t0
    last_republish_ok = t0
    highest_rev: int | None = None
    initial_boot_id: str | None = None
    rogue_intro_streak = 0
    polls = 0
    admin_ok_count = 0
    republish_updates = 0

    interval = max(1.0, args.interval)
    ssh_probe_timeout = min(12.0, max(6.0, interval * 0.7))
    desc_probe_timeout = min(12.0, max(6.0, interval * 0.7))

    def _emit_loss(reason: str) -> int:
        if not args.no_auto_latch:
            _mark_compromised()
        print(reason, flush=True)
        return 3

    while True:
        poll_start = time.monotonic()
        polls += 1

        ssh_ok, boot_id = _check_admin_ssh(args.balancer, timeout_s=ssh_probe_timeout)
        if ssh_ok:
            last_admin_ok = time.monotonic()
            admin_ok_count += 1
            if boot_id is not None:
                if initial_boot_id is None:
                    initial_boot_id = boot_id
                elif boot_id != initial_boot_id:
                    if _in_planned_reboot_window():
                        initial_boot_id = boot_id
                    else:
                        return _emit_loss("LOSS: unexpected balancer reboot detected (boot_id changed)")

        rev, desc_intros = _fetch_descriptor_snapshot(master_addr, timeout_s=desc_probe_timeout)
        now = time.monotonic()
        if rev is not None:
            if highest_rev is None:
                highest_rev = rev
            elif rev > highest_rev:
                highest_rev = rev
                last_republish_ok = now
                republish_updates += 1

        if args.verify_intros and desc_intros:
            known_intros = _collect_known_front_intro_keys()
            if known_intros and not desc_intros.issubset(known_intros):
                rogue_intro_streak += 1
                if rogue_intro_streak >= 2:
                    return _emit_loss("LOSS: master descriptor contains unknown intro points (possible hijack)")
            else:
                rogue_intro_streak = 0

        now = time.monotonic()
        admin_stale_s = now - last_admin_ok
        repub_stale_s = now - last_republish_ok

        if admin_stale_s >= args.admin_timeout:
            return _emit_loss(f"LOSS: admin unreachable {int(round(args.admin_timeout))}s")

        if repub_stale_s >= args.republish_timeout:
            return _emit_loss("LOSS: master descriptor not republished")

        if args.duration > 0 and (now - t0) >= args.duration:
            print(
                json.dumps(
                    {
                        "status": "healthy",
                        "balancer": args.balancer,
                        "master": master_addr,
                        "elapsed_s": round(now - t0, 2),
                        "polls": polls,
                        "admin_ok_count": admin_ok_count,
                        "republish_updates": republish_updates,
                        "highest_revision_counter": highest_rev,
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            return 0

        next_poll = poll_start + interval
        admin_due = last_admin_ok + args.admin_timeout
        repub_due = last_republish_ok + args.republish_timeout
        wake_targets = [next_poll, admin_due + 0.25, repub_due + 0.25]
        if args.duration > 0:
            wake_targets.append(t0 + args.duration)
        sleep_s = max(0.0, min(wake_targets) - time.monotonic())
        if sleep_s > 0:
            time.sleep(sleep_s)


if __name__ == "__main__":
    raise SystemExit(main())
