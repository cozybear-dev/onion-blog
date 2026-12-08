"""PoC thresholds and compressed production constants (spec §8)."""

from __future__ import annotations

BREAK_SUCCESS_MAX: float = 0.20
FLOOD_MULTIPLIER: int = 4
PASS_SUCCESS_MIN: float = 0.80
REACH_TIMEOUT_S: int = 60
MEDIAN_MAX_FACTOR: float = 3.0
DETECT_DROP_MAX_S: int = 900
VANGUARDS_MAX_COST_PP: float = 10.0
DEFENSE_HELPS_MIN_PP: float = 10.0
DEFENSE_HELPS_MIN_MEDIAN_GAIN: float = 0.25
SLOT_SECONDS_POC: int = 300
ADMIN_TIMEOUT_S_POC: int = 180
INTRO_HISTORY_WINDOW_S: int = 3600
GUARD_PERSIST_CHECKS: int = 2
