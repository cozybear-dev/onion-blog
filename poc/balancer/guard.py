#!/usr/bin/env python3
"""Balancer guard: polls front health + published descriptors and drops compromised fronts."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import queue
import random
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

from stem.control import Controller, EventType
from stem.descriptor.hidden_service import HiddenServiceDescriptorV3

from pocblog.descriptors import intro_auth_keys
from pocblog.introcheck import DROP_DECISIONS, Decision, DropDecider
from pocblog.obconfig import render_ob_config
from pocblog.thresholds import GUARD_PERSIST_CHECKS, INTRO_HISTORY_WINDOW_S


def _parse_checked_at(val: Any) -> float | None:
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            return float(s)
        except ValueError:
            pass
        try:
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _load_guard_state(path: Path) -> dict[str, tuple[str, DropDecider]]:
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {}
        out: dict[str, tuple[str, DropDecider]] = {}
        for name, entry in raw.items():
            if not isinstance(entry, dict):
                continue
            inst = str(entry.get("instance", "")).strip().lower()
            ddata = entry.get("decider")
            if inst and isinstance(ddata, dict):
                out[str(name)] = (inst, DropDecider.from_dict(ddata))
        return out
    except Exception:
        return {}


MAX_BALANCER_LOG_BYTES = 4 * 1024 * 1024


def trim_tmpfs_logs(run_dir: Path) -> None:
    """Prevent /run/ob tmpfs exhaustion by capping /run/ob/*.log safely without following symlinks (L-B)."""
    import stat

    for p in run_dir.glob("*.log"):
        fd: int | None = None
        try:
            flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(p), flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > MAX_BALANCER_LOG_BYTES:
                os.ftruncate(fd, 0)
        except OSError:
            continue
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _save_guard_state(path: Path, deciders: dict[str, tuple[str, DropDecider]]) -> None:
    payload = {
        name: {"instance": inst, "decider": dec.to_dict()}
        for name, (inst, dec) in sorted(deciders.items())
    }
    atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n", mode=0o600)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_line(log_path: Path, message: str, *, echo: bool = False) -> None:
    line = f"{utc_now_iso()} {message}"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()
    if echo:
        print(line, flush=True)


def atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def load_json_list(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError(f"expected JSON list in {path}, got {type(data).__name__}")
    return data


def fetch_health(health_addr: str, socks_proxy: str, timeout_s: int) -> dict[str, Any] | None:
    addr = health_addr.strip().lower()
    if not addr:
        return None
    url = f"http://{addr}/status"
    try:
        proc = subprocess.run(
            [
                "curl",
                "-sS",
                "--fail",
                "--max-filesize",
                "65536",
                "--max-time",
                str(timeout_s),
                "--socks5-hostname",
                socks_proxy,
                url,
            ],
            capture_output=True,
            text=True,
            timeout=timeout_s + 5,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    if proc.returncode != 0 or len(proc.stdout) > 65536:
        return None
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def fetch_descriptor_text(
    instance_addr: str,
    control_host: str,
    control_port: int,
    timeout_s: float,
) -> str | None:
    addr = instance_addr.strip().lower()
    if addr.endswith(".onion"):
        addr_no_suffix = addr[:-6]
    else:
        addr_no_suffix = addr
    if not addr_no_suffix:
        return None

    content_q: queue.Queue[str] = queue.Queue()
    desc_events: list[tuple[str, str]] = []

    def on_hs_desc_content(event: Any) -> None:
        ev_addr = (getattr(event, "address", None) or "").strip().lower()
        if ev_addr != addr_no_suffix:
            return
        desc_obj = getattr(event, "descriptor", None)
        if desc_obj is not None:
            body = str(desc_obj).strip()
            if len(body) >= 5:
                content_q.put(body)
                return
        # Fallback: extract raw descriptor body from the raw event text.
        raw_str = str(event)
        lines = raw_str.splitlines()
        if len(lines) >= 2:
            body_lines = lines[1:]
            if body_lines and body_lines[-1].strip() in (".", "OK"):
                body_lines = body_lines[:-1]
            body = "\n".join(body_lines).strip()
            content_q.put(body if len(body) >= 5 else "")
        else:
            content_q.put("")

    def on_hs_desc(event: Any) -> None:
        ev_addr = (getattr(event, "address", None) or "").strip().lower()
        if ev_addr == addr_no_suffix:
            desc_events.append((str(getattr(event, "action", "")), str(getattr(event, "reason", ""))))

    try:
        with Controller.from_port(address=control_host, port=control_port) as ctrl:
            ctrl.authenticate()
            ctrl.add_event_listener(on_hs_desc_content, EventType.HS_DESC_CONTENT)
            ctrl.add_event_listener(on_hs_desc, EventType.HS_DESC)
            try:
                resp = ctrl.msg(f"HSFETCH {addr_no_suffix}")
                if not resp.is_ok():
                    return None
                deadline = time.monotonic() + timeout_s
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                    try:
                        body = content_q.get(timeout=remaining)
                    except queue.Empty:
                        return None
                    if body:
                        return body
                    # Empty HS_DESC_CONTENT body signals a failed HSDir lookup;
                    # Tor may still query other HSDirs, or if none succeed we time out.
                    # Wait briefly unless we already see a terminal failure.
            finally:
                try:
                    ctrl.remove_event_listener(on_hs_desc_content)
                except Exception:
                    pass
                try:
                    ctrl.remove_event_listener(on_hs_desc)
                except Exception:
                    pass
    except Exception:
        return None


_REV_COUNTER_RE = re.compile(r"^revision-counter\s+(\d+)\s*$", re.MULTILINE)


def fetch_published_intro_keys(
    instance_addr: str,
    control_host: str,
    control_port: int,
    timeout_s: float,
) -> tuple[set[str] | None, int | None, str]:
    desc_text = fetch_descriptor_text(instance_addr, control_host, control_port, timeout_s)
    if not desc_text:
        return None, None, ""
    rev_match = _REV_COUNTER_RE.search(desc_text)
    rev = int(rev_match.group(1)) if rev_match else None
    blinded_hex = ""
    try:
        desc_obj = HiddenServiceDescriptorV3.from_str(desc_text)
        if desc_obj.signing_cert is not None:
            bk = desc_obj.signing_cert.signing_key()
            if bk:
                blinded_hex = bk.hex()
    except Exception:
        pass
    try:
        return intro_auth_keys(desc_text, instance_addr), rev, blinded_hex
    except Exception:
        return None, rev, blinded_hex


def restart_onionbalance_if_applicable(
    master_key_path: Path,
    supervisor_conf: Path,
    log_path: Path,
    *,
    echo: bool,
) -> None:
    status_proc = subprocess.run(
        ["supervisorctl", "-c", str(supervisor_conf), "status", "onionbalance"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    status_out = status_proc.stdout.strip()
    is_running = "RUNNING" in status_out or "STARTING" in status_out
    if not is_running and not master_key_path.exists():
        log_line(
            log_path,
            "action=skip_restart_onionbalance reason=not_running_and_no_master_key",
            echo=echo,
        )
        return

    res = subprocess.run(
        ["supervisorctl", "-c", str(supervisor_conf), "restart", "onionbalance"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if res.returncode != 0:
        log_line(
            log_path,
            f"action=restart_onionbalance status=error rc={res.returncode} detail={(res.stderr or res.stdout).strip()}",
            echo=echo,
        )
    else:
        log_line(log_path, "action=restart_onionbalance status=ok", echo=echo)


def run_cycle(
    *,
    deciders: dict[str, tuple[str, DropDecider]],
    rev_tracker: dict[tuple[str, str], int],
    fronts_path: Path,
    dropped_path: Path,
    config_path: Path,
    master_key_path: Path,
    log_path: Path,
    supervisor_conf: Path,
    tor_socks: str,
    tor_control_host: str,
    tor_control_port: int,
    health_timeout: int,
    desc_timeout: int,
    min_active_fronts: int,
    max_health_age_s: float = 900.0,
    state_path: Path | None = None,
    dry_run: bool,
    echo: bool,
) -> None:
    try:
        fronts = load_json_list(fronts_path)
    except Exception as exc:
        log_line(log_path, f"event=load_fronts_error error={exc}", echo=echo)
        return

    if not fronts:
        log_line(log_path, "event=no_fronts_configured", echo=echo)
        deciders.clear()
        return

    # L-7: fail closed on corrupt dropped.json so we never overwrite/wipe earlier drops.
    try:
        dropped = load_json_list(dropped_path)
    except Exception as exc:
        log_line(log_path, f"event=load_dropped_error action=abort_cycle error={exc}", echo=echo)
        return

    dropped_names = {
        str(entry["name"])
        for entry in dropped
        if isinstance(entry, dict) and entry.get("name")
    }

    # Drop cached decider state for fronts that were removed, dropped, or changed instance address.
    active_front_instances = {
        str(f["name"]): str(f["instance"]).strip().lower()
        for f in fronts
        if isinstance(f, dict) and f.get("name") and f.get("instance")
    }
    for existing_name in list(deciders.keys()):
        if existing_name in dropped_names or existing_name not in active_front_instances:
            deciders.pop(existing_name, None)
            for rk in [k for k in rev_tracker if k[0] == existing_name]:
                rev_tracker.pop(rk, None)
        elif deciders[existing_name][0] != active_front_instances[existing_name]:
            deciders.pop(existing_name, None)
            for rk in [k for k in rev_tracker if k[0] == existing_name]:
                rev_tracker.pop(rk, None)

    newly_dropped = False

    for front in fronts:
        if not isinstance(front, dict):
            continue
        name = str(front.get("name", "")).strip()
        instance = str(front.get("instance", "")).strip().lower()
        health_addr = str(front.get("health", "")).strip().lower()
        if not name or not instance:
            log_line(log_path, f"event=invalid_front_entry entry={front!r}", echo=echo)
            continue
        if name in dropped_names:
            continue

        if name not in deciders:
            deciders[name] = (
                instance,
                DropDecider(
                    persist_checks=GUARD_PERSIST_CHECKS,
                    window_s=INTRO_HISTORY_WINDOW_S,
                ),
            )
        decider = deciders[name][1]

        fetch_ts = time.time()
        published, rev, pub_blinded_hex = fetch_published_intro_keys(
            instance, tor_control_host, tor_control_port, desc_timeout
        )
        health = fetch_health(health_addr, tor_socks, health_timeout) if health_addr else None

        # H1 + H2: balancer-side fork & oscillation detection runs independently on
        # (published, rev, pub_blinded_hex) inside DropDecider.
        rev_regression = False
        if rev is not None:
            rkey = (name, pub_blinded_hex)
            prev_rev = rev_tracker.get(rkey)
            if prev_rev is not None and rev < prev_rev:
                rev_regression = True
                log_line(
                    log_path,
                    f"front={name} event=DESCRIPTOR_FORK_REGRESSION prev_rev={prev_rev} rev={rev}",
                    echo=echo,
                )
            elif prev_rev is None or rev > prev_rev:
                rev_tracker[rkey] = rev

        now = time.time()
        # M-2 / L-A: reject stale OR far-future /status as unreachable.
        health_stale = False
        checked_ts: float | None = None
        if isinstance(health, dict):
            checked_ts = _parse_checked_at(health.get("checked_at"))
            if checked_ts is None or (now - checked_ts) > max_health_age_s or (checked_ts - now) > 60.0:
                health_stale = True
                health = None
                checked_ts = None

        front_blinded_hex = str(health.get("blinded_key") or "") if isinstance(health, dict) else ""
        blinded_overlap = bool(front_blinded_hex and pub_blinded_hex and front_blinded_hex != pub_blinded_hex)
        obs_health = None if blinded_overlap else health

        decision = decider.observe(
            name,
            obs_health,
            published,
            now,
            rev=rev,
            blinded_key=pub_blinded_hex,
            checked_ts=checked_ts,
            fetch_ts=fetch_ts,
        )

        health_state = "stale" if health_stale else ("ok" if health is not None else "unreachable")
        pub_count = len(published) if published is not None else "none"
        log_line(
            log_path,
            f"front={name} decision={decision.name} health={health_state} published_intros={pub_count} rev={rev} fork={rev_regression} overlap={blinded_overlap} dry_run={dry_run}",
            echo=echo,
        )

        if decision in DROP_DECISIONS:
            if dry_run:
                continue
            # H-1 / M1 / M-B floor: apply min_active_fronts floor to EVERY drop decision
            # (including DROP_SELF_REPORTED_MISMATCH). At the floor, alert only so the fleet never drains.
            active_remaining = len([n for n in active_front_instances if n not in dropped_names])
            if active_remaining <= min_active_fronts:
                log_line(
                    log_path,
                    f"front={name} event=ALERT_MIN_FRONTS_FLOOR active_remaining={active_remaining} min_active={min_active_fronts} reason={decision.name}",
                    echo=echo,
                )
                continue

            dropped.append(
                {
                    "name": name,
                    "instance": instance,
                    "reason": decision.name,
                    "at": utc_now_iso(),
                }
            )
            dropped_names.add(name)
            deciders.pop(name, None)
            for rk in [k for k in rev_tracker if k[0] == name]:
                rev_tracker.pop(rk, None)
            newly_dropped = True

    if state_path is not None and not dry_run:
        try:
            _save_guard_state(state_path, deciders)
        except OSError as exc:
            log_line(log_path, f"event=save_state_error error={exc}", echo=echo)
    if not dry_run:
        trim_tmpfs_logs(log_path.parent)

    if newly_dropped and not dry_run:
        atomic_write_text(dropped_path, json.dumps(dropped, indent=2) + "\n", mode=0o644)

        remaining_instances: list[tuple[str, str]] = [
            (str(f["name"]).strip(), str(f["instance"]).strip().lower())
            for f in fronts
            if isinstance(f, dict)
            and f.get("name")
            and f.get("instance")
            and str(f["name"]).strip() not in dropped_names
        ]
        if remaining_instances:
            rendered = render_ob_config(str(master_key_path), remaining_instances)
            atomic_write_text(config_path, rendered, mode=0o644)
            log_line(
                log_path,
                f"action=render_config remaining={[n for n, _ in remaining_instances]}",
                echo=echo,
            )
        else:
            log_line(
                log_path,
                "action=skip_render_config reason=no_remaining_instances",
                echo=echo,
            )

        restart_onionbalance_if_applicable(
            master_key_path, supervisor_conf, log_path, echo=echo
        )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Onionbalance front health and descriptor guard")
    parser.add_argument("--once", action="store_true", help="Run one check cycle and exit")
    parser.add_argument("--dry-run", action="store_true", help="Do not drop fronts or restart onionbalance")
    parser.add_argument("--fronts", type=Path, default=Path("/var/lib/poc/fronts.json"))
    parser.add_argument("--dropped", type=Path, default=Path("/var/lib/poc/dropped.json"))
    parser.add_argument("--config", type=Path, default=Path("/run/ob/config.yaml"))
    parser.add_argument("--master-key", type=Path, default=Path("/run/ob/master.key"))
    parser.add_argument("--log", type=Path, default=Path("/run/ob/guard.log"))
    parser.add_argument("--interval", type=float, default=60.0)
    parser.add_argument("--min-active-fronts", type=int, default=2)
    parser.add_argument(
        "--max-health-age",
        type=float,
        default=float(os.environ.get("GUARD_MAX_HEALTH_AGE_S", "240")),
        help="Treat front /status older than this many seconds as stale/unreachable (M-2 / L-A).",
    )
    parser.add_argument(
        "--state",
        type=Path,
        default=Path("/var/lib/poc/guard_state.json"),
        help="Persistent path for DropDecider state across guard restarts.",
    )
    parser.add_argument("--tor-socks", default="127.0.0.1:9050")
    parser.add_argument("--tor-control-host", default="127.0.0.1")
    parser.add_argument("--tor-control-port", type=int, default=9051)
    parser.add_argument("--health-timeout", type=int, default=30)
    parser.add_argument("--desc-timeout", type=int, default=30)
    parser.add_argument(
        "--supervisor-conf",
        type=Path,
        default=Path("/etc/poc/balancer/supervisord.conf"),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    echo = bool(args.once or args.dry_run)
    deciders: dict[str, tuple[str, DropDecider]] = _load_guard_state(args.state)
    rev_tracker: dict[tuple[str, str], int] = {}

    while True:
        run_cycle(
            deciders=deciders,
            rev_tracker=rev_tracker,
            fronts_path=args.fronts,
            dropped_path=args.dropped,
            config_path=args.config,
            master_key_path=args.master_key,
            log_path=args.log,
            supervisor_conf=args.supervisor_conf,
            tor_socks=args.tor_socks,
            tor_control_host=args.tor_control_host,
            tor_control_port=args.tor_control_port,
            health_timeout=args.health_timeout,
            desc_timeout=args.desc_timeout,
            min_active_fronts=max(1, args.min_active_fronts),
            max_health_age_s=max(30.0, args.max_health_age),
            state_path=args.state,
            dry_run=args.dry_run,
            echo=echo,
        )
        if args.once:
            return 0
        # M3: add +-15% jitter to polling interval to resist periodic timing analysis.
        base = max(1.0, args.interval)
        jitter = random.uniform(-0.15 * base, 0.15 * base)
        time.sleep(max(1.0, base + jitter))


if __name__ == "__main__":
    sys.exit(main())
