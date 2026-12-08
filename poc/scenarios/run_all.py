#!/usr/bin/env python3
"""Orchestrate PoC checks and scenarios in plan order (Task 22).

Host-side stdlib-only runner.

Usage:
    python3 poc/scenarios/run_all.py [--past-checkpoint] [--checks-only] [--dry-run]
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys
import time

SCENARIOS_DIR = Path(__file__).resolve().parent
POC_DIR = SCENARIOS_DIR.parent
REPO_ROOT = POC_DIR.parent
COMPOSE_FILE = POC_DIR / "compose.yaml"
FLOOD_SCRIPT = POC_DIR / "flood" / "flood.py"

CHECKPOINT_MESSAGE = (
    "CHECKPOINT: show the owner poc/results/s1_baseline.json and "
    "poc/results/break_level.json, then rerun with --past-checkpoint"
)


@dataclass(frozen=True)
class Step:
    name: str
    script: Path
    phase: str  # "check", "pre", "post"
    optional_flood: bool = False
    requires_unprovisioned_balancer: bool = False


# NOTE on check scripts:
# check_base.py stops/restarts `egress`; check_front.py, check_endgame_front.py,
# and check_operator.py recreate/reset containers or expect unprovisioned state.
# Those are omitted here so running the suite on a live provisioned cluster does
# not destroy state mid-suite. check_balancer.py checks an unprovisioned balancer
# (asserts /run/ob/master.key is absent) and is automatically skipped when the
# live balancer is already provisioned.
CHECK_STEPS: tuple[Step, ...] = (
    Step("check_audit", POC_DIR / "endgame" / "check_audit.py", "check"),
    Step("check_tornet", POC_DIR / "tests" / "integration" / "check_tornet.py", "check"),
    Step(
        "check_balancer",
        POC_DIR / "tests" / "integration" / "check_balancer.py",
        "check",
        requires_unprovisioned_balancer=True,
    ),
    Step("check_tools", POC_DIR / "tests" / "integration" / "check_tools.py", "check"),
)

PRE_CHECKPOINT_SCENARIOS: tuple[Step, ...] = (
    Step("s9_leaks", SCENARIOS_DIR / "s9_leaks.py", "pre"),
    Step("s8_content", SCENARIOS_DIR / "s8_content.py", "pre"),
    Step("s1_baseline", SCENARIOS_DIR / "s1_baseline.py", "pre"),
    Step(
        "s1b_break_level",
        SCENARIOS_DIR / "s1b_break_level.py",
        "pre",
        optional_flood=True,
    ),
)

POST_CHECKPOINT_SCENARIOS: tuple[Step, ...] = (
    Step(
        "s2_web_flood",
        SCENARIOS_DIR / "s2_web_flood.py",
        "post",
        optional_flood=True,
    ),
    Step(
        "s3_tor_flood",
        SCENARIOS_DIR / "s3_tor_flood.py",
        "post",
        optional_flood=True,
    ),
    Step("s4_seizure", SCENARIOS_DIR / "s4_seizure.py", "post"),
    Step("s5_stolen_key", SCENARIOS_DIR / "s5_stolen_key.py", "post"),
    Step("s6_balancer_loss", SCENARIOS_DIR / "s6_balancer_loss.py", "post"),
    Step("s7_address_move", SCENARIOS_DIR / "s7_address_move.py", "post"),
)


@dataclass
class StepResult:
    name: str
    status: str  # "PASS", "FAIL", "SKIP"
    elapsed_s: float = 0.0
    detail: str = ""


def balancer_is_provisioned() -> bool:
    """Return True if the live balancer container already has /run/ob/master.key."""
    try:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "exec",
                "-T",
                "balancer",
                "test",
                "-e",
                "/run/ob/master.key",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            timeout=15,
            check=False,
        )
        return proc.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def skip_reason(step: Step, *, check_live_balancer: bool) -> str | None:
    """Return a skip reason if *step* should be skipped cleanly, else None."""
    if step.optional_flood and (not step.script.is_file() or not FLOOD_SCRIPT.is_file()):
        return "poc/flood not installed"
    if step.requires_unprovisioned_balancer and check_live_balancer and balancer_is_provisioned():
        return "balancer already provisioned (/run/ob/master.key present)"
    return None


def execute_step(step: Step) -> StepResult:
    """Run one check or scenario script without aborting on failure."""
    reason = skip_reason(step, check_live_balancer=True)
    if reason is not None:
        print(f"SKIP {step.name}: {reason}", flush=True)
        return StepResult(name=step.name, status="SKIP", detail=reason)

    if not step.script.is_file():
        detail = f"script missing: {step.script.relative_to(REPO_ROOT)}"
        print(f"FAIL {step.name}: {detail}", flush=True)
        return StepResult(name=step.name, status="FAIL", detail=detail)

    rel = step.script.relative_to(REPO_ROOT)
    print(f"==> Running {step.name} ({rel})", flush=True)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, str(step.script)],
            cwd=str(REPO_ROOT),
            check=False,
        )
        elapsed = time.monotonic() - t0
    except OSError as exc:
        elapsed = time.monotonic() - t0
        print(f"FAIL {step.name}: {exc}", flush=True)
        return StepResult(name=step.name, status="FAIL", elapsed_s=elapsed, detail=str(exc))

    if proc.returncode == 0:
        return StepResult(name=step.name, status="PASS", elapsed_s=elapsed)
    return StepResult(
        name=step.name,
        status="FAIL",
        elapsed_s=elapsed,
        detail=f"exit {proc.returncode}",
    )


def print_dry_run(
    *,
    checks_only: bool,
    past_checkpoint: bool,
) -> None:
    """Print the ordered execution plan without invoking any step."""
    live_balancer_provisioned = balancer_is_provisioned()
    print("DRY RUN: planned execution order", flush=True)

    def _show(steps: tuple[Step, ...]) -> None:
        for step in steps:
            rel = step.script.relative_to(REPO_ROOT)
            if step.optional_flood and (not step.script.is_file() or not FLOOD_SCRIPT.is_file()):
                print(f"  [SKIP] {step.name:18s} ({rel}) -- poc/flood not installed", flush=True)
            elif step.requires_unprovisioned_balancer and live_balancer_provisioned:
                print(
                    f"  [SKIP] {step.name:18s} ({rel}) -- balancer already provisioned "
                    "(/run/ob/master.key present)",
                    flush=True,
                )
            elif not step.script.is_file():
                print(f"  [MISS] {step.name:18s} ({rel})", flush=True)
            else:
                print(f"  [RUN ] {step.name:18s} ({rel})", flush=True)

    _show(CHECK_STEPS)
    if checks_only:
        print("  [STOP] --checks-only requested", flush=True)
        return

    _show(PRE_CHECKPOINT_SCENARIOS)
    if not past_checkpoint:
        print(f"  [STOP] {CHECKPOINT_MESSAGE}", flush=True)
        return

    print("  [PASS] --past-checkpoint set; continuing to post-checkpoint scenarios", flush=True)
    _show(POST_CHECKPOINT_SCENARIOS)


def print_tally(results: list[StepResult]) -> int:
    """Print a concise final tally and return 0 if no executed step failed."""
    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    skipped = sum(1 for r in results if r.status == "SKIP")

    print("\n=== run_all summary ===", flush=True)
    for res in results:
        if res.status == "SKIP":
            print(f"  SKIP  {res.name:18s} ({res.detail})", flush=True)
        elif res.status == "FAIL":
            detail = f", {res.detail}" if res.detail else ""
            print(f"  FAIL  {res.name:18s} ({res.elapsed_s:.1f}s{detail})", flush=True)
        else:
            print(f"  PASS  {res.name:18s} ({res.elapsed_s:.1f}s)", flush=True)
    print(f"Totals: {passed} passed, {failed} failed, {skipped} skipped", flush=True)
    return 0 if failed == 0 else 1


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Onion Blog PoC check scripts and scenarios in plan order.",
    )
    parser.add_argument(
        "--past-checkpoint",
        action="store_true",
        help="Continue past the s1/s1b checkpoint into s2..s7.",
    )
    parser.add_argument(
        "--checks-only",
        action="store_true",
        help="Run only the non-destructive check scripts and exit.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the planned execution order without running anything.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.dry_run:
        print_dry_run(
            checks_only=args.checks_only,
            past_checkpoint=args.past_checkpoint,
        )
        return 0

    results: list[StepResult] = []

    for step in CHECK_STEPS:
        results.append(execute_step(step))

    if args.checks_only:
        return print_tally(results)

    for step in PRE_CHECKPOINT_SCENARIOS:
        results.append(execute_step(step))

    if not args.past_checkpoint:
        print(CHECKPOINT_MESSAGE, flush=True)
        return print_tally(results)

    for step in POST_CHECKPOINT_SCENARIOS:
        results.append(execute_step(step))

    return print_tally(results)


if __name__ == "__main__":
    raise SystemExit(main())
