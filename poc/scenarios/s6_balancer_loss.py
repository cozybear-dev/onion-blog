#!/usr/bin/env python3
"""Scenario 6: Balancer loss (planned reboot, window expiry, and unplanned kill)."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import (  # noqa: E402
    RESULTS_DIR,
    RUNBOOKS_DIR,
    Summary,
    compose,
    dexec,
    master_addr,
    master_intro_points,
    measure,
    op_ssh,
    scenario,
    sh,
    wait_until,
)
from pocblog.stats import flood_passes  # noqa: E402
from pocblog.thresholds import ADMIN_TIMEOUT_S_POC  # noqa: E402


def _load_baseline() -> Summary:
    path = RESULTS_DIR / "s1_baseline.json"
    if not path.is_file():
        raise RuntimeError(f"missing baseline results file: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    summary_dict = raw.get("data", {}).get("summary")
    if not isinstance(summary_dict, dict):
        raise RuntimeError(f"missing data.summary in {path}")
    return Summary.from_dict(summary_dict)


def _wait_balancer_ssh(timeout_s: float = 150.0) -> None:
    def _ssh_ok() -> bool:
        try:
            op_ssh("balancer", "ping", timeout=25)
            return True
        except subprocess.SubprocessError:
            return False

    if not wait_until(_ssh_ok, timeout_s=timeout_s, interval_s=4):
        raise RuntimeError(f"balancer SSH not reachable via op-admin within {timeout_s}s")


def _read_balancer_status() -> str:
    return (
        dexec("op-admin", ["cat", "/home/op/state/balancer_status"], timeout=20)
        .decode("utf-8", errors="replace")
        .strip()
        .lower()
    )


def _wait_master_publishing(master: str, timeout_s: float = 120.0) -> None:
    def _ready() -> bool:
        try:
            st = dexec(
                "balancer",
                ["supervisorctl", "-c", "/etc/poc/balancer/supervisord.conf", "status", "onionbalance"],
                timeout=15,
            ).decode("utf-8", errors="replace")
            if "RUNNING" not in st:
                return False
            pts = master_intro_points(addr=master, via="reader", retries=1, timeout_s=20.0)
            return bool(pts)
        except Exception:
            return False

    if not wait_until(_ready, timeout_s=timeout_s, interval_s=5):
        raise RuntimeError(f"balancer onionbalance did not publish descriptor for {master} within {timeout_s}s")


def main() -> None:
    with scenario("s6_balancer_loss") as data:
        baseline = _load_baseline()
        master = master_addr()
        data["master_address"] = master
        data["baseline"] = baseline.to_dict()

        # Pre-check: ensure balancer is healthy and not already compromised.
        _wait_balancer_ssh(timeout_s=90.0)
        initial_status = _read_balancer_status()
        assert initial_status == "ok", f"expected balancer_status='ok' at start, got {initial_status!r}"
        _wait_master_publishing(master, timeout_s=90.0)

        # 1. Measure normal Onionbalance master descriptor republish interval.
        meas_out = sh(
            sys.executable,
            str(RUNBOOKS_DIR / "watch_balancer.py"),
            "--measure-republish",
            "--measure-samples",
            "2",
            "--measure-poll",
            "5",
            "--measure-timeout",
            "180",
            timeout=210,
        ).decode("utf-8", errors="replace")
        meas_lines = [ln.strip() for ln in meas_out.splitlines() if ln.strip()]
        assert meas_lines, "watch_balancer.py --measure-republish produced empty output"
        meas_info: dict[str, Any] = json.loads(meas_lines[-1])
        observed_republish_s = float(meas_info["observed_republish_s"])
        republish_timeout_s = max(90, int(round(3.0 * observed_republish_s)))
        data["observed_republish_s"] = observed_republish_s
        data["republish_intervals_s"] = meas_info.get("intervals_s", [])
        data["republish_timeout_s"] = republish_timeout_s
        data["republish_measure"] = meas_info

        # 2. Planned reboot: reprovision --begin-planned-reboot while 20 reader attempts span the reboot.
        reprov_proc = subprocess.Popen(
            [
                sys.executable,
                str(RUNBOOKS_DIR / "reprovision_master.py"),
                "--key",
                "master",
                "--begin-planned-reboot",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(1.5)
        planned_summary = measure(master, attempts=20, concurrency=5)
        reprov_stdout, reprov_stderr = reprov_proc.communicate(timeout=300)
        data["planned_reboot"] = {
            "reprovision_rc": reprov_proc.returncode,
            "reprovision_stdout": reprov_stdout.strip(),
            "reprovision_stderr": reprov_stderr.strip(),
            "summary": planned_summary.to_dict(),
        }
        assert reprov_proc.returncode == 0, (
            f"planned reprovision_master.py failed (rc={reprov_proc.returncode}): "
            f"{reprov_stderr.strip() or reprov_stdout.strip()}"
        )
        assert flood_passes(planned_summary, baseline), (
            f"planned reboot reader attempts failed baseline rule: "
            f"planned={planned_summary.to_dict()} baseline={baseline.to_dict()}"
        )

        # 3. Window expiry: unplanned balancer restart without opening a window -> must exit 4.
        compose("restart", "balancer", timeout=120)
        _wait_balancer_ssh(timeout_s=150.0)

        exp_proc = subprocess.run(
            [
                sys.executable,
                str(RUNBOOKS_DIR / "reprovision_master.py"),
                "--key",
                "master",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        data["window_expiry"] = {
            "rc": exp_proc.returncode,
            "stdout": exp_proc.stdout.strip(),
            "stderr": exp_proc.stderr.strip(),
        }
        assert exp_proc.returncode == 4, (
            f"expected reprovision_master.py without window to exit 4, got {exp_proc.returncode}: "
            f"stdout={exp_proc.stdout.strip()!r} stderr={exp_proc.stderr.strip()!r}"
        )

        # Re-provision balancer cleanly before the unplanned kill test so balancer is actively publishing.
        restore_proc = subprocess.run(
            [
                sys.executable,
                str(RUNBOOKS_DIR / "reprovision_master.py"),
                "--key",
                "master",
                "--begin-planned-reboot",
            ],
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )
        assert restore_proc.returncode == 0, (
            f"failed to restore balancer before unplanned kill test (rc={restore_proc.returncode}): "
            f"{restore_proc.stderr.strip() or restore_proc.stdout.strip()}"
        )
        _wait_master_publishing(master, timeout_s=120.0)

        # 4. Unplanned kill: docker kill balancer -> 10 cached attempts pass -> watch_balancer exits 3 ->
        #    docker start balancer -> reprovision_master refuses with exit 3 ("compromised").
        compose("kill", "balancer", timeout=30)

        unplanned_summary = measure(master, attempts=10, concurrency=5)
        assert flood_passes(unplanned_summary, baseline), (
            f"unplanned kill cached-descriptor attempts failed baseline rule: "
            f"unplanned={unplanned_summary.to_dict()} baseline={baseline.to_dict()}"
        )

        watch_max_s = ADMIN_TIMEOUT_S_POC + 60
        watch_t0 = time.monotonic()
        watch_proc = subprocess.run(
            [
                sys.executable,
                str(RUNBOOKS_DIR / "watch_balancer.py"),
                "--admin-timeout",
                str(ADMIN_TIMEOUT_S_POC),
                "--republish-timeout",
                str(republish_timeout_s),
                "--duration",
                "300",
                "--interval",
                "15",
            ],
            capture_output=True,
            text=True,
            timeout=watch_max_s + 15,
            check=False,
        )
        watch_elapsed_s = round(time.monotonic() - watch_t0, 2)
        watch_combined = (watch_proc.stdout + "\n" + watch_proc.stderr).strip()
        post_watch_status = _read_balancer_status()

        data["unplanned_kill"] = {
            "cached_summary": unplanned_summary.to_dict(),
            "watch_rc": watch_proc.returncode,
            "watch_elapsed_s": watch_elapsed_s,
            "watch_output": watch_combined,
            "balancer_status": post_watch_status,
        }

        assert watch_proc.returncode == 3, (
            f"expected watch_balancer.py to exit 3, got {watch_proc.returncode}: {watch_combined!r}"
        )
        assert watch_elapsed_s <= watch_max_s, (
            f"watch_balancer.py took {watch_elapsed_s}s > {watch_max_s}s"
        )
        assert "LOSS:" in watch_combined, f"watch_balancer.py output missing 'LOSS:': {watch_combined!r}"
        assert post_watch_status == "compromised", (
            f"expected op-admin balancer_status='compromised', got {post_watch_status!r}"
        )

        # Restart balancer and confirm reprovision_master.py still refuses with exit 3 ("compromised").
        compose("start", "balancer", timeout=60)
        _wait_balancer_ssh(timeout_s=150.0)

        refuse_proc = subprocess.run(
            [
                sys.executable,
                str(RUNBOOKS_DIR / "reprovision_master.py"),
                "--key",
                "master",
                "--begin-planned-reboot",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        refuse_combined = (refuse_proc.stdout + "\n" + refuse_proc.stderr).strip()
        data["unplanned_kill"]["reprovision_refuse_rc"] = refuse_proc.returncode
        data["unplanned_kill"]["reprovision_refuse_output"] = refuse_combined

        assert refuse_proc.returncode == 3, (
            f"expected reprovision_master.py on compromised balancer to exit 3, got {refuse_proc.returncode}: "
            f"{refuse_combined!r}"
        )
        assert "compromised" in refuse_combined.lower(), (
            f"expected 'compromised' in reprovision_master.py refusal, got {refuse_combined!r}"
        )


if __name__ == "__main__":
    main()
