"""Statistics and PASS/FAIL evaluation helpers (stdlib only)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import math
import statistics
from typing import Any

from .thresholds import (
    BREAK_SUCCESS_MAX,
    DEFENSE_HELPS_MIN_MEDIAN_GAIN,
    DEFENSE_HELPS_MIN_PP,
    MEDIAN_MAX_FACTOR,
    PASS_SUCCESS_MIN,
    VANGUARDS_MAX_COST_PP,
)

_EPS = 1e-9


class BreakLevelNotFound(Exception):
    """Raised when the service does not break up to max_rate."""


@dataclass(frozen=True)
class Attempt:
    ok: bool
    seconds: float | None


@dataclass(frozen=True)
class Summary:
    attempts: int
    successes: int
    success_rate: float
    median_s: float | None
    p90_s: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempts": self.attempts,
            "successes": self.successes,
            "success_rate": self.success_rate,
            "median_s": self.median_s,
            "p90_s": self.p90_s,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Summary:
        return cls(
            attempts=int(data["attempts"]),
            successes=int(data["successes"]),
            success_rate=float(data["success_rate"]),
            median_s=None if data["median_s"] is None else float(data["median_s"]),
            p90_s=None if data["p90_s"] is None else float(data["p90_s"]),
        )


def _percentile(sorted_values: Sequence[float], q: float) -> float:
    n = len(sorted_values)
    idx = q * (n - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(sorted_values[lo])
    return float(sorted_values[lo] + (idx - lo) * (sorted_values[hi] - sorted_values[lo]))


def summarize(attempts: Sequence[Attempt]) -> Summary:
    total = len(attempts)
    if total == 0:
        return Summary(
            attempts=0,
            successes=0,
            success_rate=0.0,
            median_s=None,
            p90_s=None,
        )

    successes = sum(1 for a in attempts if a.ok)
    times = sorted(float(a.seconds) for a in attempts if a.ok and a.seconds is not None)
    median_s = float(statistics.median(times)) if times else None
    p90_s = _percentile(times, 0.90) if times else None
    return Summary(
        attempts=total,
        successes=successes,
        success_rate=successes / total,
        median_s=median_s,
        p90_s=p90_s,
    )


def flood_passes(under: Summary, baseline: Summary) -> bool:
    if under.median_s is None or baseline.median_s is None:
        return False
    return (
        under.success_rate >= PASS_SUCCESS_MIN
        and under.median_s <= MEDIAN_MAX_FACTOR * baseline.median_s
    )


def find_break_level(
    measure_at: Callable[[float], Summary],
    start_rate: float,
    bisect_steps: int = 3,
    max_rate: float = 10_000,
) -> float:
    if start_rate <= 0:
        raise ValueError("start_rate must be positive")

    rate = float(start_rate)
    last_pass: float | None = None
    first_fail: float | None = None

    while rate <= max_rate:
        summary = measure_at(rate)
        if summary.success_rate < BREAK_SUCCESS_MAX:
            first_fail = rate
            break
        last_pass = rate
        rate *= 2.0

    if first_fail is None:
        raise BreakLevelNotFound(f"did not reach break level up to rate {max_rate}")

    if last_pass is None:
        return float(first_fail)

    low = last_pass
    high = first_fail
    for _ in range(bisect_steps):
        mid = float(round((low + high) / 2.0))
        if mid <= low or mid >= high:
            break
        summary = measure_at(mid)
        if summary.success_rate < BREAK_SUCCESS_MAX:
            high = mid
        else:
            low = mid

    return float(high)


def vanguards_acceptable(on: Summary, off: Summary) -> bool:
    drop_pp = (off.success_rate - on.success_rate) * 100.0
    return drop_pp <= VANGUARDS_MAX_COST_PP + _EPS


def defense_helps(on: Summary, off: Summary) -> bool:
    gain_pp = (on.success_rate - off.success_rate) * 100.0
    if gain_pp >= DEFENSE_HELPS_MIN_PP - _EPS:
        return True
    if on.median_s is not None and off.median_s is not None and off.median_s > 0:
        median_gain = (off.median_s - on.median_s) / off.median_s
        if median_gain >= DEFENSE_HELPS_MIN_MEDIAN_GAIN - _EPS:
            return True
    return False
