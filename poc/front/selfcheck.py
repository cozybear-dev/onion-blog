#!/usr/bin/env python3
"""Front descriptor self-check: compares own intro points (tor-public:9051) against published (tor-admin:9152)."""

from __future__ import annotations

import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import queue
import sys
import tempfile
import time
from typing import Any

from stem.control import Controller, EventType
from stem.descriptor.hidden_service import HiddenServiceDescriptorV3

from pocblog.introcheck import IntroHistory
from pocblog.safefs import read_onion_hostname_safe
from pocblog.thresholds import GUARD_PERSIST_CHECKS, INTRO_HISTORY_WINDOW_S


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_line(log_path: Path, message: str) -> None:
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"{utc_now_iso()} {message}\n")
            fh.flush()
    except OSError:
        pass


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


def strip_onion_suffix(addr: str) -> str:
    clean = addr.strip().lower()
    return clean[:-6] if clean.endswith(".onion") else clean


def parse_descriptor_info(
    desc_text: str,
    instance_addr: str,
) -> tuple[bytes | None, set[str], Counter[str], int | None] | None:
    """Decrypt a v3 descriptor and return (blinded_key, auth_keys, relay_fp_counts, revision_counter)."""
    addr = instance_addr.strip().lower()
    if not addr or not desc_text or not desc_text.strip():
        return None
    try:
        desc = HiddenServiceDescriptorV3.from_str(desc_text)
        blinded = desc.signing_cert.signing_key() if desc.signing_cert is not None else None
        rev_raw = getattr(desc, "revision_counter", None)
        rev = int(rev_raw) if rev_raw is not None else None
        inner = desc.decrypt(addr)
        keys: set[str] = set()
        relays: Counter[str] = Counter()
        for ip in inner.introduction_points:
            if ip.auth_key_cert is None or not ip.auth_key_cert.key:
                return None
            keys.add(base64.b64encode(ip.auth_key_cert.key).decode("ascii"))
            for ls in ip.link_specifiers:
                if ls.type == 2 and ls.value:
                    relays[ls.value.hex().upper()] += 1
                    break
        return blinded, keys, relays, rev
    except Exception:
        return None


def _parse_established_intro_relays(circ_status: str, addr_no_suffix: str) -> Counter[str]:
    """Return multiset of endpoint relay fingerprints for established HS_SERVICE_INTRO circuits."""
    relays: Counter[str] = Counter()
    target = addr_no_suffix.strip().lower()
    for raw in circ_status.splitlines():
        parts = raw.split()
        if len(parts) < 4 or parts[1] != "BUILT":
            continue
        kv: dict[str, str] = {}
        for tok in parts[3:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
        if (
            kv.get("PURPOSE") != "HS_SERVICE_INTRO"
            or kv.get("HS_STATE") != "HSSI_ESTABLISHED"
            or kv.get("REND_QUERY", "").strip().lower() != target
        ):
            continue
        last_hop = parts[2].split(",")[-1]
        if last_hop.startswith("$"):
            fp = last_hop[1:].split("~", 1)[0].split("=", 1)[0].upper()
            if len(fp) == 40:
                relays[fp] += 1
    return relays


def read_own_state(
    instance_addr: str,
    control_host: str,
    control_port: int,
) -> tuple[bytes | None, set[str], Counter[str], Counter[str], int | None] | None:
    """Read own current descriptor info (including revision counter) plus established intro relays."""
    addr_no_suffix = strip_onion_suffix(instance_addr)
    if not addr_no_suffix:
        return None
    try:
        with Controller.from_port(address=control_host, port=control_port) as ctrl:
            ctrl.authenticate()
            desc_text = ctrl.get_info(f"hs/service/desc/id/{addr_no_suffix}")
            circ_status = ctrl.get_info("circuit-status")
        parsed = parse_descriptor_info(desc_text, instance_addr)
        if parsed is None:
            return None
        own_blinded, own_keys, own_relays, own_rev = parsed
        all_intro_relays = _parse_established_intro_relays(circ_status, addr_no_suffix)
        return own_blinded, own_keys, own_relays, all_intro_relays, own_rev
    except Exception:
        return None


def read_own_intro_points(
    instance_addr: str,
    control_host: str,
    control_port: int,
) -> set[str] | None:
    state = read_own_state(instance_addr, control_host, control_port)
    return state[1] if state is not None else None


def fetch_published_descriptor_text(
    instance_addr: str,
    control_host: str,
    control_port: int,
    timeout_s: float,
) -> str | None:
    addr_no_suffix = strip_onion_suffix(instance_addr)
    if not addr_no_suffix:
        return None

    content_q: queue.Queue[str] = queue.Queue()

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

    try:
        with Controller.from_port(address=control_host, port=control_port) as ctrl:
            ctrl.authenticate()
            ctrl.add_event_listener(on_hs_desc_content, EventType.HS_DESC_CONTENT)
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
            finally:
                try:
                    ctrl.remove_event_listener(on_hs_desc_content)
                except Exception:
                    pass
    except Exception:
        return None


def fetch_published_info(
    instance_addr: str,
    control_host: str,
    control_port: int,
    timeout_s: float,
) -> tuple[bytes | None, set[str], Counter[str], int | None] | None:
    desc_text = fetch_published_descriptor_text(
        instance_addr, control_host, control_port, timeout_s
    )
    if not desc_text:
        return None
    return parse_descriptor_info(desc_text, instance_addr)


def fetch_published_intro_points(
    instance_addr: str,
    control_host: str,
    control_port: int,
    timeout_s: float,
) -> set[str] | None:
    info = fetch_published_info(instance_addr, control_host, control_port, timeout_s)
    return info[1] if info is not None else None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Front descriptor self-check daemon")
    parser.add_argument("--once", action="store_true", help="Run one cycle and exit")
    parser.add_argument("--hostname", type=Path, default=Path("/run/onion/instance/hostname"))
    parser.add_argument("--out", type=Path, default=Path("/run/onion/selfcheck.json"))
    parser.add_argument("--log", type=Path, default=Path("/run/onion/selfcheck.log"))
    parser.add_argument("--public-host", default="127.0.0.1")
    parser.add_argument("--public-port", type=int, default=9051)
    parser.add_argument("--admin-host", default="127.0.0.1")
    parser.add_argument("--admin-port", type=int, default=9152)
    parser.add_argument("--fetch-timeout", type=float, default=25.0)
    parser.add_argument("--interval", type=float, default=60.0)
    parser.add_argument("--bootstrap-interval", type=float, default=5.0)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    history = IntroHistory(window_s=INTRO_HISTORY_WINDOW_S)
    # M-B: track all own intro points generated since boot (bounded to 2048 keys) so
    # stale HSDirs (>1h old) never cause false mismatch drops, and require the SAME
    # unknown intro key(s) to persist across 2 consecutive non-stale fetches.
    seen_since_boot: list[str] = []
    seen_since_boot_set: set[str] = set()
    prev_unknown: set[str] = set()
    unknown_streak = 0
    current_addr = ""
    last_own: set[str] = set()
    last_good_checked_at = ""
    max_own_rev_by_period: dict[str, int] = {}

    def _record_own(keys: set[str], ts: float) -> None:
        history.record(keys, ts)
        for k in keys:
            if k not in seen_since_boot_set:
                seen_since_boot.append(k)
                seen_since_boot_set.add(k)
        if len(seen_since_boot) > 2048:
            drop_n = len(seen_since_boot) - 2048
            for old_k in seen_since_boot[:drop_n]:
                seen_since_boot_set.discard(old_k)
            del seen_since_boot[:drop_n]

    while True:
        # C6-M1: read /run/onion/instance/hostname strictly without following symlinks and validate v3 onion format.
        instance_addr = read_onion_hostname_safe(args.hostname)

        if instance_addr != current_addr:
            current_addr = instance_addr
            history = IntroHistory(window_s=INTRO_HISTORY_WINDOW_S)
            seen_since_boot.clear()
            seen_since_boot_set.clear()
            prev_unknown.clear()
            max_own_rev_by_period.clear()
            unknown_streak = 0
            last_own = set()
            last_good_checked_at = ""

        now = time.time()
        own_state: tuple[bytes | None, set[str], Counter[str], Counter[str], int | None] | None = None
        own_state_after: tuple[bytes | None, set[str], Counter[str], Counter[str], int | None] | None = None
        own_blinded_hex = ""
        own_rev: int | None = None
        published_info: tuple[bytes | None, set[str], Counter[str], int | None] | None = None
        published_points: set[str] | None = None
        pub_rev: int | None = None
        blinded_mismatch = False
        stale_pub = False

        if instance_addr:
            own_state = read_own_state(
                instance_addr, args.public_host, args.public_port
            )
            if own_state is not None:
                own_blinded, own_keys, _own_relays, _all_relays, own_rev = own_state
                own_blinded_hex = own_blinded.hex() if own_blinded else ""
                last_own = set(own_keys)
                _record_own(own_keys, now)
                if own_rev is not None:
                    prev_max = max_own_rev_by_period.get(own_blinded_hex, -1)
                    if own_rev > prev_max:
                        max_own_rev_by_period[own_blinded_hex] = own_rev

            published_info = fetch_published_info(
                instance_addr, args.admin_host, args.admin_port, args.fetch_timeout
            )
            # M-B: re-read own state AFTER HSFETCH completes to eliminate the race where Tor
            # rotates an intro point and uploads a fresh descriptor while HSFETCH is in flight.
            own_state_after = read_own_state(
                instance_addr, args.public_host, args.public_port
            )
            if own_state_after is not None:
                ab, akeys, _ar, _allr, arev = own_state_after
                ab_hex = ab.hex() if ab else ""
                last_own = set(akeys)
                _record_own(akeys, time.time())
                if arev is not None:
                    prev_max = max_own_rev_by_period.get(ab_hex, -1)
                    if arev > prev_max:
                        max_own_rev_by_period[ab_hex] = arev
                own_state = own_state_after
                own_blinded_hex = ab_hex
                own_rev = arev

            if published_info is not None:
                pub_blinded, pub_keys, _pub_relays, pub_rev = published_info
                published_points = pub_keys
                pub_blinded_hex = pub_blinded.hex() if pub_blinded else ""
                if (
                    own_state is not None
                    and pub_blinded is not None
                    and own_state[0] is not None
                    and pub_blinded != own_state[0]
                ):
                    blinded_mismatch = True
                # M-B: treat a fetched descriptor with revision_counter < own max rev as stale HSDir copy.
                known_max_rev = max_own_rev_by_period.get(pub_blinded_hex)
                if pub_rev is not None and known_max_rev is not None and pub_rev < known_max_rev:
                    stale_pub = True

        now = time.time()
        known_recent = history.known(now)
        known_recent_ordered = history.known_ordered(now)
        status = "unknown"
        unk_count = 0

        # Low-1: if own_state_after is None (tor-public unreachable/restarting), do NOT compare
        # published against stale pre-failure history; report "unknown" and keep streak unchanged.
        if (
            own_state_after is not None
            and published_points is not None
            and known_recent
            and not blinded_mismatch
            and not stale_pub
        ):
            unk = set(published_points) - known_recent - seen_since_boot_set
            unk_count = len(unk)
            if unk:
                if prev_unknown and (prev_unknown & unk):
                    unknown_streak += 1
                else:
                    unknown_streak = 1
                prev_unknown = set(unk)
                if unknown_streak >= GUARD_PERSIST_CHECKS:
                    status = "mismatch"
                else:
                    status = "ok"
            else:
                unknown_streak = 0
                prev_unknown.clear()
                status = "ok"
        elif stale_pub:
            status = "ok"

        # C5-L1 / C6-L1: only advance checked_at when tor-public was actually read (own_state_after is not None);
        # emit explicit own_read_ok so guard distinguishes unreadable tor-public from HSFETCH failures.
        own_read_ok = own_state_after is not None
        if own_read_ok:
            last_good_checked_at = utc_now_iso()
        checked_at_out = last_good_checked_at or utc_now_iso()

        payload = {
            "instance_address": instance_addr,
            "blinded_key": own_blinded_hex,
            "own_intro_points": sorted(last_own),
            "recent_intro_points": known_recent_ordered,
            "own_read_ok": own_read_ok,
            "selfcheck": status,
            "checked_at": checked_at_out,
        }
        try:
            atomic_write_text(args.out, json.dumps(payload, indent=2, sort_keys=True) + "\n")
        except OSError as exc:
            log_line(args.log, f"addr={instance_addr or 'none'} event=write_error error={exc}")

        log_line(
            args.log,
            f"addr={instance_addr or 'none'} status={status} own_read_ok={own_read_ok} own={len(last_own)} "
            f"recent={len(known_recent)} pub={len(published_points) if published_points is not None else 'none'} "
            f"unknown={unk_count} streak={unknown_streak} blinded_mismatch={blinded_mismatch}",
        )

        if args.once:
            return 0

        # C6-I4: once bootstrapped (instance_addr and known_recent exist), sleep the full interval
        # even when HSFETCH returns unknown so we do not burn Tor's 15-minute HSDir fetch budget.
        bootstrapped = bool(instance_addr and known_recent)
        sleep_s = args.interval if (status in {"ok", "mismatch"} or bootstrapped) else args.bootstrap_interval
        time.sleep(max(1.0, sleep_s))


if __name__ == "__main__":
    sys.exit(main())
