from __future__ import annotations

import pytest

from pocblog.stats import (
    Attempt,
    BreakLevelNotFound,
    Summary,
    defense_helps,
    find_break_level,
    flood_passes,
    summarize,
    vanguards_acceptable,
)
from pocblog.thresholds import (
    ADMIN_TIMEOUT_S_POC,
    BREAK_SUCCESS_MAX,
    DEFENSE_HELPS_MIN_MEDIAN_GAIN,
    DEFENSE_HELPS_MIN_PP,
    DETECT_DROP_MAX_S,
    FLOOD_MULTIPLIER,
    GUARD_PERSIST_CHECKS,
    INTRO_HISTORY_WINDOW_S,
    MEDIAN_MAX_FACTOR,
    PASS_SUCCESS_MIN,
    REACH_TIMEOUT_S,
    SLOT_SECONDS_POC,
    VANGUARDS_MAX_COST_PP,
)


def test_thresholds_exact_values():
    assert BREAK_SUCCESS_MAX == 0.20
    assert FLOOD_MULTIPLIER == 4
    assert PASS_SUCCESS_MIN == 0.80
    assert REACH_TIMEOUT_S == 60
    assert MEDIAN_MAX_FACTOR == 3.0
    assert DETECT_DROP_MAX_S == 900
    assert VANGUARDS_MAX_COST_PP == 10.0
    assert DEFENSE_HELPS_MIN_PP == 10.0
    assert DEFENSE_HELPS_MIN_MEDIAN_GAIN == 0.25
    assert SLOT_SECONDS_POC == 300
    assert ADMIN_TIMEOUT_S_POC == 180
    assert INTRO_HISTORY_WINDOW_S == 3600
    assert GUARD_PERSIST_CHECKS == 2


def test_summarize_median_over_successes_only():
    s = summarize([Attempt(True, 2.0), Attempt(True, 4.0), Attempt(False, None)])
    assert (s.attempts, s.successes) == (3, 2) and s.median_s == 3.0
    assert abs(s.success_rate - 2 / 3) < 1e-9
    assert s.p90_s is not None and 2.0 <= s.p90_s <= 4.0


def test_summarize_empty_and_all_failed():
    empty = summarize([])
    assert empty == Summary(0, 0, 0.0, None, None)

    failed = summarize([Attempt(False, None), Attempt(False, 5.0)])
    assert failed == Summary(2, 0, 0.0, None, None)

    single = summarize([Attempt(True, 3.5)])
    assert single == Summary(1, 1, 1.0, 3.5, 3.5)


def test_summary_dict_roundtrip():
    s = Summary(10, 8, 0.8, 2.5, 4.1)
    assert Summary.from_dict(s.to_dict()) == s

    s_none = Summary(5, 0, 0.0, None, None)
    assert Summary.from_dict(s_none.to_dict()) == s_none


def test_flood_passes_boundaries():
    base = Summary(50, 50, 1.0, 10.0, 12.0)
    assert flood_passes(Summary(50, 40, 0.80, 30.0, 40.0), base)  # exactly 80%, exactly 3x
    assert not flood_passes(Summary(50, 39, 0.78, 10.0, 12.0), base)
    assert not flood_passes(Summary(50, 50, 1.0, 30.01, 40.0), base)
    assert not flood_passes(Summary(50, 0, 0.0, None, None), base)
    assert not flood_passes(Summary(50, 50, 1.0, 10.0, 12.0), Summary(50, 0, 0.0, None, None))


def test_find_break_level_doubles_then_bisects():
    seen: list[float] = []

    def measure(r: float) -> Summary:
        seen.append(r)
        return Summary(30, 0 if r >= 13 else 30, 0.0 if r >= 13 else 1.0, None, None)

    assert find_break_level(measure, start_rate=1) == 13.0  # 1,2,4,8,16 -> bisect 12,14,13
    assert seen == [1.0, 2.0, 4.0, 8.0, 16.0, 12.0, 14.0, 13.0]


def test_find_break_level_breaks_at_start_rate():
    f = lambda r: Summary(10, 0, 0.0, None, None)
    assert find_break_level(f, start_rate=2) == 2.0


def test_find_break_level_gives_up():
    with pytest.raises(BreakLevelNotFound):
        find_break_level(lambda r: Summary(10, 10, 1.0, 1.0, 1.0), 1, max_rate=64)


def test_vanguards_cost_rule():
    off = Summary(100, 90, 0.90, 5.0, 6.0)
    assert vanguards_acceptable(Summary(100, 80, 0.80, 5.0, 6.0), off)  # 10 pp exactly
    assert not vanguards_acceptable(Summary(100, 79, 0.79, 5.0, 6.0), off)

    # Floating-point boundary: 0.80 - 0.70 == 0.10000000000000009 in IEEE 754
    off2 = Summary(100, 80, 0.80, 5.0, 6.0)
    assert vanguards_acceptable(Summary(100, 70, 0.70, 5.0, 6.0), off2)
    assert not vanguards_acceptable(Summary(100, 69, 0.69, 5.0, 6.0), off2)


def test_defense_helps_rule():
    off = Summary(100, 60, 0.60, 20.0, 30.0)
    assert defense_helps(Summary(100, 70, 0.70, 20.0, 30.0), off)  # +10 pp
    assert defense_helps(Summary(100, 60, 0.60, 15.0, 30.0), off)  # median 25% lower
    assert not defense_helps(Summary(100, 65, 0.65, 18.0, 30.0), off)

    # Floating-point boundary: 0.80 - 0.70 == 0.10000000000000009, 0.30 - 0.20 == 0.09999999999999998
    off_fp = Summary(100, 20, 0.20, 20.0, 30.0)
    assert defense_helps(Summary(100, 30, 0.30, 20.0, 30.0), off_fp)

    # None medians do not crash
    off_none = Summary(100, 0, 0.0, None, None)
    assert defense_helps(Summary(100, 10, 0.10, 5.0, 6.0), off_none)
    assert not defense_helps(Summary(100, 5, 0.05, 5.0, 6.0), off_none)
