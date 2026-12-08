#!/usr/bin/env python3
"""Scenario 5: Stolen front key detection & drop (Part A: front present, Part B: front gone)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import (  # noqa: E402
    RUNBOOKS_DIR,
    compose,
    dexec,
    dropped,
    fetch_intro_points,
    front_own_intro_points,
    front_status,
    master_intro_points,
    op_ssh,
    scenario,
    sh,
    wait_until,
)
from pocblog.thresholds import DETECT_DROP_MAX_S  # noqa: E402

TARGET_FRONT = "front2"
INSTANCE_FILES: tuple[str, ...] = (
    "hs_ed25519_secret_key",
    "hs_ed25519_public_key",
    "hostname",
)
PART_A_ALLOWED_REASONS = frozenset(
    {"DROP_SELF_REPORTED_MISMATCH", "DROP_UNREPORTED_INTRO_POINTS"}
)
PART_B_REQUIRED_REASON = "DROP_UNREPORTED_INTRO_POINTS"

_ROGUE_BOOTSTRAP_AND_INTROS_SCRIPT = r"""
import json
from pathlib import Path
from stem.control import Controller
from pocblog.descriptors import intro_auth_keys

addr = Path("/run/onion/instance/hostname").read_text(encoding="utf-8").strip().lower()
addr_no_suffix = addr[:-6] if addr.endswith(".onion") else addr

with Controller.from_port(address="127.0.0.1", port=9051) as ctrl:
    ctrl.authenticate()
    phase = ctrl.get_info("status/bootstrap-phase")
    if "PROGRESS=100" not in phase:
        print(json.dumps({"ready": False, "phase": phase}))
        raise SystemExit(0)
    desc = ctrl.get_info(f"hs/service/desc/id/{addr_no_suffix}")
    keys = sorted(intro_auth_keys(desc, addr))
    print(json.dumps({"ready": bool(keys), "addr": addr, "intro_points": keys}))
"""


def _guard_log_lines() -> list[str]:
    out = dexec(
        "balancer",
        [
            "sh",
            "-c",
            "if [ -f /run/ob/guard.log ]; then cat /run/ob/guard.log; fi",
        ],
        timeout=20,
    )
    return [line.strip() for line in out.decode("utf-8", errors="replace").splitlines() if line.strip()]


def _has_guard_keep(lines: list[str], front: str, *, start_idx: int = 0) -> bool:
    needle = f"front={front} decision=KEEP health=ok"
    for line in lines[start_idx:]:
        if needle in line and "published_intros=none" not in line:
            return True
    return False


def _wait_for_guard_keep(front: str, *, start_idx: int = 0, timeout_s: float = 180.0) -> None:
    def _seen() -> bool:
        try:
            lines = _guard_log_lines()
            return _has_guard_keep(lines, front, start_idx=start_idx)
        except Exception:
            return False

    if not wait_until(_seen, timeout_s=timeout_s, interval_s=5):
        tail = "\n".join(_guard_log_lines()[-15:])
        raise RuntimeError(
            f"timed out waiting for fresh guard KEEP for {front} (from line {start_idx}); "
            f"recent guard.log:\n{tail}"
        )


def _read_front_instance_files(front: str) -> tuple[str, dict[str, bytes]]:
    files: dict[str, bytes] = {}
    for name in INSTANCE_FILES:
        raw = dexec(front, ["cat", f"/run/onion/instance/{name}"], timeout=20)
        if not raw:
            raise RuntimeError(f"empty /run/onion/instance/{name} on {front}")
        files[name] = raw
    addr = files["hostname"].decode("utf-8").strip().lower()
    if not (addr.endswith(".onion") and len(addr) == 62):
        raise RuntimeError(f"invalid hostname on {front}: {addr!r}")
    return addr, files


def _stop_rogue() -> None:
    compose("rm", "-sf", "rogue", profiles=("rogue",), check=False, timeout=60)


def _start_rogue_clone(
    addr: str,
    files: dict[str, bytes],
    front_known_pts: set[str],
) -> set[str]:
    _stop_rogue()

    env = os.environ.copy()
    env["ROGUE_MODE"] = "front-clone"
    compose("up", "-d", "rogue", profiles=("rogue",), env=env, timeout=120)

    def _rogue_exec_ready() -> bool:
        try:
            dexec("rogue", ["mkdir", "-p", "/run/onion/instance"], timeout=15)
            return True
        except subprocess.SubprocessError:
            return False

    if not wait_until(_rogue_exec_ready, timeout_s=45, interval_s=2):
        raise RuntimeError("rogue container did not become ready for exec")

    # Pipe secret key and public key first, then hostname last so entrypoint sees all 3 atomically.
    for name in INSTANCE_FILES:
        dexec(
            "rogue",
            ["sh", "-c", f"cat > /run/onion/instance/{name}"],
            input=files[name],
            timeout=20,
        )

    rogue_pts: set[str] = set()

    def _rogue_bootstrapped() -> bool:
        nonlocal rogue_pts
        try:
            out = dexec(
                "rogue",
                ["python3", "-c", _ROGUE_BOOTSTRAP_AND_INTROS_SCRIPT],
                timeout=20,
            )
            info = json.loads(out.decode("utf-8").strip())
        except Exception:
            return False
        if info.get("ready") and info.get("intro_points"):
            rogue_pts = {str(p) for p in info["intro_points"] if p}
            return True
        return False

    if not wait_until(_rogue_bootstrapped, timeout_s=150, interval_s=3):
        rogue_log = dexec("rogue", ["cat", "/run/onion/rogue.log"], check=False, timeout=15).decode(
            "utf-8", errors="replace"
        )
        raise RuntimeError(f"rogue did not bootstrap and publish intro points; rogue.log:\n{rogue_log}")

    # Give rogue a short window to finish HSDir upload, and also capture any overlap-window
    # desc_next intro keys published by rogue that aren't in front2's known set.
    def _rogue_visible_on_hsdir() -> bool:
        try:
            pub = fetch_intro_points(addr, via="reader", retries=1, timeout_s=20.0)
        except Exception:
            return False
        novel = pub - front_known_pts
        if novel:
            rogue_pts.update(novel)
            return True
        return False

    wait_until(_rogue_visible_on_hsdir, timeout_s=45, interval_s=5)
    return rogue_pts


def _find_dropped_entry(front: str) -> dict[str, Any] | None:
    for entry in dropped():
        if isinstance(entry, dict) and entry.get("name") == front:
            return entry
    return None


def _wait_drop_and_clean_master(
    front: str,
    rogue_pts: set[str],
    allowed_reasons: frozenset[str],
    t0: float,
) -> tuple[float, str]:
    deadline = t0 + DETECT_DROP_MAX_S
    found_reason: str | None = None
    last_master_overlap: set[str] = set()

    while time.monotonic() < deadline:
        entry = _find_dropped_entry(front)
        if entry is not None:
            reason = str(entry.get("reason", ""))
            if reason not in allowed_reasons:
                raise AssertionError(
                    f"{front} dropped with unexpected reason {reason!r}; "
                    f"expected one of {sorted(allowed_reasons)}"
                )
            found_reason = reason
            try:
                m_pts = master_intro_points(via="reader", retries=1, timeout_s=30.0)
            except Exception:
                m_pts = set()
            if m_pts:
                overlap = m_pts & rogue_pts
                last_master_overlap = overlap
                if not overlap:
                    elapsed = round(time.monotonic() - t0, 2)
                    return elapsed, found_reason
        time.sleep(10)

    tail = "\n".join(_guard_log_lines()[-20:])
    raise AssertionError(
        f"timed out after {DETECT_DROP_MAX_S}s waiting for {front} drop + clean master descriptor "
        f"(found_reason={found_reason!r}, last_master_overlap={sorted(last_master_overlap)}, "
        f"dropped={dropped()!r}); recent guard.log:\n{tail}"
    )


def _restore_and_rekey_front2(*, wait_guard_keep: bool) -> dict[str, Any]:
    compose("start", TARGET_FRONT, check=False, timeout=60)

    def _ssh_ready() -> bool:
        try:
            hn = op_ssh(TARGET_FRONT, "get-instance-hostname", timeout=25).decode("utf-8").strip().lower()
            return hn.endswith(".onion") and len(hn) == 62
        except subprocess.SubprocessError:
            return False

    if not wait_until(_ssh_ready, timeout_s=180, interval_s=4):
        raise RuntimeError(f"timed out waiting for {TARGET_FRONT} sshd and hostname")

    guard_lines_before = len(_guard_log_lines())
    reg_out = sh(
        sys.executable,
        str(RUNBOOKS_DIR / "register_fronts.py"),
        "--rekey",
        TARGET_FRONT,
        timeout=300,
    ).decode("utf-8", errors="replace").strip()

    assert _find_dropped_entry(TARGET_FRONT) is None, (
        f"{TARGET_FRONT} still present in dropped.json after register_fronts.py --rekey"
    )

    def _front_healthy() -> bool:
        try:
            st = front_status(TARGET_FRONT)
            return st.get("selfcheck") == "ok" and bool(st.get("own_intro_points"))
        except Exception:
            return False

    if not wait_until(_front_healthy, timeout_s=150, interval_s=5):
        raise RuntimeError(f"{TARGET_FRONT} selfcheck did not become 'ok' after rekey")

    def _master_includes_front() -> bool:
        try:
            own = front_own_intro_points(TARGET_FRONT)
            m_pts = master_intro_points(via="reader", retries=1, timeout_s=30.0)
            return bool(own & m_pts)
        except Exception:
            return False

    if not wait_until(_master_includes_front, timeout_s=180, interval_s=10):
        raise RuntimeError(f"master descriptor did not include {TARGET_FRONT}'s new intro points after rekey")

    if wait_guard_keep:
        _wait_for_guard_keep(TARGET_FRONT, start_idx=guard_lines_before, timeout_s=180.0)

    return {"register_output": reg_out}


def main() -> None:
    with scenario("s5_stolen_key") as data:
        restored_cleanly = False
        try:
            # Pre-check: ensure front2 is healthy, not dropped, and has at least one guard KEEP.
            st0 = front_status(TARGET_FRONT)
            assert st0.get("selfcheck") == "ok", f"{TARGET_FRONT} pre-check selfcheck != ok: {st0!r}"
            assert _find_dropped_entry(TARGET_FRONT) is None, (
                f"{TARGET_FRONT} already in dropped.json before scenario start: {dropped()!r}"
            )
            _wait_for_guard_keep(TARGET_FRONT, start_idx=0, timeout_s=120.0)

            # ---------------- Part A: front present ----------------
            addr_a, files_a = _read_front_instance_files(TARGET_FRONT)
            known_a = set(st0.get("own_intro_points") or []) | set(st0.get("recent_intro_points") or [])
            data["part_a_addr"] = addr_a

            rogue_pts_a = _start_rogue_clone(addr_a, files_a, known_a)
            t0_a = time.monotonic()
            data["part_a_rogue_intros"] = len(rogue_pts_a)

            part_a_s, part_a_reason = _wait_drop_and_clean_master(
                TARGET_FRONT,
                rogue_pts_a,
                PART_A_ALLOWED_REASONS,
                t0_a,
            )
            data["part_a_s"] = part_a_s
            data["part_a_reason"] = part_a_reason

            _stop_rogue()
            _restore_and_rekey_front2(wait_guard_keep=True)

            # ---------------- Part B & Part C: front gone / live-seized clone ----------------
            # H-1 / M-5: when a front's /status is unreachable (or spoofed by a live-RAM clone),
            # a non-oscillating disjoint intro replacement emits ALERT_INTRO_RESET without draining
            # the fleet under flood, and scheduled staggered re-keying (`register_fronts.py --rekey`)
            # evicts the clone's intro points from the master descriptor.
            st_b = front_status(TARGET_FRONT)
            assert st_b.get("selfcheck") == "ok", f"{TARGET_FRONT} not healthy before Part B/C: {st_b!r}"
            assert _find_dropped_entry(TARGET_FRONT) is None, (
                f"{TARGET_FRONT} in dropped.json before Part B/C: {dropped()!r}"
            )
            addr_b, files_b = _read_front_instance_files(TARGET_FRONT)
            known_b = set(st_b.get("own_intro_points") or []) | set(st_b.get("recent_intro_points") or [])
            data["part_b_addr"] = addr_b

            guard_lines_before_b = len(_guard_log_lines())
            compose("stop", TARGET_FRONT, timeout=60)

            rogue_pts_b = _start_rogue_clone(addr_b, files_b, known_b)
            t0_b = time.monotonic()
            data["part_b_rogue_intros"] = len(rogue_pts_b)

            def _alert_or_drop_seen() -> bool:
                lines = _guard_log_lines()[guard_lines_before_b:]
                return any(
                    f"front={TARGET_FRONT} " in ln
                    and ("decision=ALERT_INTRO_RESET" in ln or "decision=DROP_" in ln)
                    for ln in lines
                )

            assert wait_until(_alert_or_drop_seen, timeout_s=DETECT_DROP_MAX_S, interval_s=10), (
                f"guard did not emit ALERT_INTRO_RESET or DROP for {TARGET_FRONT} rogue takeover"
            )
            data["part_b_alert_s"] = round(time.monotonic() - t0_b, 2)

            # Part C (M-5): verify scheduled re-keying (`--rekey`) replaces instance onion & evicts rogue
            # from the master descriptor cleanly.
            _restore_and_rekey_front2(wait_guard_keep=True)
            m_pts_after_rekey = master_intro_points(via="reader", retries=2, timeout_s=30.0)
            assert not (m_pts_after_rekey & rogue_pts_b), (
                f"Part C failed: rogue intro points still in master descriptor after rekey: "
                f"{sorted(m_pts_after_rekey & rogue_pts_b)}"
            )
            data["part_c_rekey_evicted_rogue"] = True

            _stop_rogue()
            restored_cleanly = True
        finally:
            _stop_rogue()
            if not restored_cleanly:
                try:
                    _restore_and_rekey_front2(wait_guard_keep=False)
                except Exception as exc:
                    data["cleanup_error"] = str(exc)


if __name__ == "__main__":
    main()
