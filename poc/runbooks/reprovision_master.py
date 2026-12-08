#!/usr/bin/env python3
"""Host-side runbook: reprovision master or backup Onionbalance key into balancer tmpfs."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import COMPOSE_FILE, compose, dexec, op_ssh, wait_until  # noqa: E402

PLANNED_REBOOT_WINDOW_S = 600

_START_OB_SCRIPT = r"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from pocblog.obconfig import render_ob_config

config_path = Path("/run/ob/config.yaml")
fronts_path = Path("/var/lib/poc/fronts.json")
dropped_path = Path("/var/lib/poc/dropped.json")
master_key_path = Path("/run/ob/master.key")

if not config_path.is_file() and fronts_path.is_file():
    fronts = json.loads(fronts_path.read_text(encoding="utf-8"))
    dropped_names = set()
    if dropped_path.is_file():
        try:
            for item in json.loads(dropped_path.read_text(encoding="utf-8")):
                if isinstance(item, dict) and item.get("name"):
                    dropped_names.add(str(item["name"]))
        except Exception:
            pass
    instances = [
        (str(f["name"]).strip(), str(f["instance"]).strip().lower())
        for f in fronts
        if isinstance(f, dict) and f.get("name") and f.get("instance") and str(f["name"]).strip() not in dropped_names
    ]
    if instances:
        rendered = render_ob_config(str(master_key_path), instances)
        fd, tmp_name = tempfile.mkstemp(prefix=".config.yaml.", dir=str(config_path.parent))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(rendered)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, config_path)

if config_path.is_file():
    st = subprocess.run(
        ["supervisorctl", "-c", "/etc/poc/balancer/supervisord.conf", "status", "onionbalance"],
        capture_output=True,
        text=True,
    )
    action = "restart" if ("RUNNING" in st.stdout or "STARTING" in st.stdout) else "start"
    subprocess.run(
        ["supervisorctl", "-c", "/etc/poc/balancer/supervisord.conf", action, "onionbalance"],
        capture_output=True,
        text=True,
        check=True,
    )
    print("started")
else:
    print("deferred_no_config")
"""


def _read_state_file(name: str) -> str | None:
    res = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "op-admin",
            "cat",
            f"/home/op/state/{name}",
        ],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        return None
    return res.stdout.decode("utf-8", errors="replace").strip()


def _wait_target_ssh(target: str, timeout_s: float = 150.0) -> None:
    def ssh_ok() -> bool:
        try:
            op_ssh(target, "ping", timeout=35)
            return True
        except subprocess.SubprocessError:
            return False

    if not wait_until(ssh_ok, timeout_s=timeout_s, interval_s=4):
        raise RuntimeError(f"target {target} not reachable via SSH from op-admin within {timeout_s}s")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reprovision master or backup key into a balancer's tmpfs.")
    parser.add_argument("--key", choices=["master", "backup"], required=True)
    parser.add_argument("--target", choices=["balancer", "balancer-b"], default="balancer")
    parser.add_argument(
        "--begin-planned-reboot",
        action="store_true",
        help="Open a planned-reboot window, restart the target balancer, and reprovision the key.",
    )
    parser.add_argument(
        "--confirmed",
        action="store_true",
        help="Required confirmation flag when provisioning the offline backup key.",
    )
    args = parser.parse_args(argv)

    # Check compromised status BEFORE --begin-planned-reboot so a compromised balancer can never be reused.
    status = (_read_state_file("balancer_status") or "").strip().lower()
    if args.key == "backup":
        if not args.confirmed:
            print("refusing to export offline backup key without --confirmed", file=sys.stderr, flush=True)
            return 2
        if args.target == "balancer" and status == "compromised":
            print("refusing to send offline backup key to compromised balancer", file=sys.stderr, flush=True)
            return 3
    if args.key == "master" and status == "compromised":
        print("balancer marked compromised; run move_address.py", file=sys.stderr, flush=True)
        return 3

    if args.begin_planned_reboot:
        now_ts = int(time.time())
        dexec(
            "op-admin",
            ["sh", "-c", f"mkdir -p /home/op/state && printf '%s\\n' '{now_ts}' > /home/op/state/planned_reboot"],
            timeout=20,
        )
        profiles = ("move",) if args.target == "balancer-b" else ()
        compose("restart", args.target, profiles=profiles, timeout=120)
        _wait_target_ssh(args.target, timeout_s=150.0)

    if args.key == "master":
        raw_ts = _read_state_file("planned_reboot")
        valid_window = False
        if raw_ts:
            try:
                planned_ts = float(raw_ts)
                age = time.time() - planned_ts
                if -60.0 <= age <= PLANNED_REBOOT_WINDOW_S:
                    valid_window = True
            except ValueError:
                valid_window = False
        if not valid_window:
            print("no planned reboot in progress; unplanned loss = compromised", file=sys.stderr, flush=True)
            return 4

    _wait_target_ssh(args.target, timeout_s=120.0)

    # Pipe raw key bytes: op-vault -> host memory -> op-admin stdin -> ssh target tmpfs /run/ob/master.key.
    key_bytes = dexec("op-vault", ["python3", "/opt/op/vault.py", "export", args.key], timeout=30)
    if not key_bytes:
        raise RuntimeError(f"op-vault exported empty key for {args.key}")

    op_ssh(
        args.target,
        "push-master-key",
        input=key_bytes,
        timeout=60,
    )

    op_ssh(args.target, "ensure-config", timeout=60)
    state_out = op_ssh(args.target, "reload-ob", timeout=60).decode("utf-8").strip()

    # Consume the planned-reboot window so it cannot be reused by a subsequent unscheduled call.
    if args.key == "master":
        dexec("op-admin", ["rm", "-f", "/home/op/state/planned_reboot"], timeout=20)

    print(
        json.dumps(
            {
                "key": args.key,
                "target": args.target,
                "onionbalance": state_out,
            },
            sort_keys=True,
        ),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
