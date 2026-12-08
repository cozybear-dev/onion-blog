#!/usr/bin/env python3
"""Host-side runbook: (re)register front instance addresses with a balancer over SSH."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import FRONTS, compose, dexec, op_ssh, wait_until  # noqa: E402
from pocblog.obconfig import render_ob_config  # noqa: E402

_V3_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")

_UPDATE_BALANCER_SCRIPT = r"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

payload = json.loads(sys.stdin.read())
fronts = payload["fronts"]
config_yaml = payload["config_yaml"]
clear_names = set(payload["clear_names"])

def atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

dropped_path = Path("/var/lib/poc/dropped.json")
if dropped_path.is_file():
    try:
        dropped = json.loads(dropped_path.read_text(encoding="utf-8"))
        if not isinstance(dropped, list):
            dropped = []
    except Exception:
        dropped = []
else:
    dropped = []

# H4 fix: ONLY clear a dropped entry when the front is in clear_names AND its instance address changed
# (or the drop entry did not record an instance address). Never silently re-admit a still-compromised front!
new_inst_by_name = {
    str(f["name"]): str(f["instance"]).strip().lower()
    for f in fronts
    if isinstance(f, dict) and f.get("name") and f.get("instance")
}
new_dropped = []
for entry in dropped:
    if not isinstance(entry, dict):
        continue
    ename = str(entry.get("name", ""))
    einst = str(entry.get("instance", "")).strip().lower()
    if ename in clear_names and (not einst or new_inst_by_name.get(ename, "") != einst):
        continue
    new_dropped.append(entry)
atomic_write(dropped_path, json.dumps(new_dropped, indent=2) + "\n", mode=0o644)

# Exclude any fronts that remain in dropped.json from the rendered Onionbalance config!
still_dropped = {str(e.get("name", "")) for e in new_dropped if isinstance(e, dict)}
active_fronts = [f for f in fronts if str(f.get("name", "")) not in still_dropped]
atomic_write(Path("/var/lib/poc/fronts.json"), json.dumps(fronts, indent=2) + "\n", mode=0o644)

if still_dropped and active_fronts:
    from pocblog.obconfig import render_ob_config
    effective_yaml = render_ob_config(
        "/run/ob/master.key",
        [(str(f["name"]), str(f["instance"]).strip().lower()) for f in active_fronts],
    )
else:
    effective_yaml = config_yaml
atomic_write(Path("/run/ob/config.yaml"), effective_yaml, mode=0o644)

restarted = False
if Path("/run/ob/master.key").is_file():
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
    restarted = True

print(json.dumps({"restarted_onionbalance": restarted, "dropped_remaining": len(new_dropped)}))
"""


def _read_instance_over_ssh(front: str, *, avoid: str | None = None, timeout_s: float = 150.0) -> str:
    result: list[str] = []

    def try_read() -> bool:
        try:
            raw = op_ssh(front, "get-instance-hostname", timeout=35).decode("utf-8").strip().lower()
        except subprocess.SubprocessError:
            return False
        if not _V3_ONION_RE.fullmatch(raw):
            return False
        if avoid and raw == avoid:
            return False
        result.clear()
        result.append(raw)
        return True

    if not wait_until(try_read, timeout_s=timeout_s, interval_s=4):
        raise RuntimeError(f"timed out waiting for valid instance hostname from {front} over SSH")
    return result[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Register front instance addresses on the balancer.")
    parser.add_argument(
        "--rekey",
        choices=[*FRONTS, "all"],
        default=None,
        help="Restart the named front (or 'all') to force fresh instance onion keys before registering.",
    )
    parser.add_argument(
        "--balancer",
        choices=["balancer", "balancer-b"],
        default="balancer",
        help="Target balancer host (default: balancer).",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Register reachable fronts even if some fronts are offline/seized (H4 degraded operation).",
    )
    args = parser.parse_args(argv)

    rekey_targets: list[str] = []
    old_addrs: dict[str, str] = {}
    if args.rekey:
        rekey_targets = list(FRONTS) if args.rekey == "all" else [args.rekey]
        for front in rekey_targets:
            try:
                old = op_ssh(front, "get-instance-hostname", timeout=25).decode("utf-8").strip().lower()
                if _V3_ONION_RE.fullmatch(old):
                    old_addrs[front] = old
            except subprocess.SubprocessError:
                pass
        compose("restart", *rekey_targets, timeout=180)

    inventory = json.loads(dexec("op-admin", ["cat", "/home/op/inventory.json"], timeout=20).decode("utf-8"))

    fronts_payload: list[dict[str, str]] = []
    instances: list[tuple[str, str]] = []
    skipped_fronts: list[str] = []
    for front in FRONTS:
        try:
            inst_addr = _read_instance_over_ssh(
                front,
                avoid=old_addrs.get(front),
                timeout_s=45.0 if args.allow_partial and front not in rekey_targets else 180.0,
            )
            health_addr = op_ssh(front, "get-health-hostname", timeout=35).decode("utf-8").strip().lower()
        except (RuntimeError, subprocess.SubprocessError):
            if not args.allow_partial:
                raise
            skipped_fronts.append(front)
            continue
        fronts_payload.append({"name": front, "instance": inst_addr, "health": health_addr})
        instances.append((front, inst_addr))

    if not instances:
        raise RuntimeError("no fronts reachable for registration")

    def balancer_ssh_ready() -> bool:
        try:
            op_ssh(args.balancer, "ping", timeout=35)
            return True
        except subprocess.SubprocessError:
            return False

    if not wait_until(balancer_ssh_ready, timeout_s=120, interval_s=4):
        raise RuntimeError(f"target balancer {args.balancer} not reachable over SSH")

    # Sync balancer health client-auth with each front's current ephemeral tmpfs health-onion (H1 + N3 + C8-C1).
    health_map = {f["name"]: f["health"] for f in fronts_payload if f.get("health")}
    if health_map:
        pub_auth_map = json.loads(
            op_ssh(args.balancer, "gen-health-auth", input=json.dumps(health_map).encode("utf-8"), timeout=60).decode("utf-8")
        )
        if not isinstance(pub_auth_map, dict) or set(pub_auth_map.keys()) != set(health_map.keys()):
            raise RuntimeError(f"balancer gen-health-auth returned unexpected keys: {sorted(pub_auth_map) if isinstance(pub_auth_map, dict) else type(pub_auth_map).__name__}")
        for fname, pub_line in sorted(pub_auth_map.items()):
            clean_line = str(pub_line).strip()
            if not re.fullmatch(r"^[a-z][a-z0-9-]{0,31}$", str(fname)) or not re.fullmatch(r"^descriptor:x25519:[A-Z2-7]{52}$", clean_line):
                raise RuntimeError(f"REFUSED: invalid gen-health-auth entry for {fname!r}")
            op_ssh(fname, "set-health-auth", input=(clean_line + "\n").encode("utf-8"), timeout=45)

    # H4 fix: only clear dropped entries for fronts that were explicitly re-keyed.
    clear_names = list(rekey_targets)
    update_input = json.dumps(
        {
            "fronts": fronts_payload,
            "clear_names": clear_names,
        }
    ).encode("utf-8")

    out = op_ssh(
        args.balancer,
        "update-fronts",
        input=update_input,
        timeout=90,
    ).decode("utf-8").strip()
    op_ssh(args.balancer, "reload-ob", timeout=60)

    print(
        json.dumps(
            {
                "balancer": args.balancer,
                "instances": {name: addr for name, addr in instances},
                "update": json.loads(out) if out else {},
            },
            sort_keys=True,
        ),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
