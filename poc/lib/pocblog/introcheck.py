"""Intro-point history tracking and balancer front-drop decision logic (stdlib-only)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
import json
from typing import Any


class IntroHistory:
    """Sliding-window set of introduction point keys observed for a front."""

    def __init__(self, window_s: int = 3600) -> None:
        if window_s < 0:
            raise ValueError(f"window_s must be non-negative, got {window_s}")
        self.window_s = int(window_s)
        self._seen: dict[str, float] = {}

    def record(self, points: Iterable[str], now: float) -> None:
        """Record introduction point keys as seen at timestamp `now`."""
        now_f = float(now)
        for point in points:
            self._seen[str(point)] = now_f
        cutoff = now_f - self.window_s
        expired = [point for point, ts in self._seen.items() if ts < cutoff]
        for point in expired:
            del self._seen[point]

    def known(self, now: float) -> set[str]:
        """Return all introduction point keys still within the sliding window at `now`."""
        cutoff = float(now) - self.window_s
        return {point for point, ts in self._seen.items() if ts >= cutoff}

    def known_ordered(self, now: float) -> list[str]:
        """Return in-window introduction point keys ordered newest-first (N-1)."""
        cutoff = float(now) - self.window_s
        items = [(ts, point) for point, ts in self._seen.items() if ts >= cutoff]
        items.sort(key=lambda item: (-item[0], item[1]))
        return [point for _, point in items]

    def to_dict(self) -> dict[str, Any]:
        return {"window_s": self.window_s, "seen": dict(self._seen)}

    def to_json(self) -> str:
        """Serialize history state to JSON."""
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IntroHistory:
        if not isinstance(data, dict) or "window_s" not in data or "seen" not in data:
            raise ValueError("invalid IntroHistory dict")
        hist = cls(window_s=int(data["window_s"]))
        seen = data["seen"]
        if not isinstance(seen, dict):
            raise ValueError("invalid IntroHistory seen mapping")
        hist._seen = {str(k): float(v) for k, v in seen.items()}
        return hist

    @classmethod
    def from_json(cls, s: str) -> IntroHistory:
        """Deserialize history state from JSON produced by `to_json`."""
        return cls.from_dict(json.loads(s))


def unknown_points(published: set[str], history: IntroHistory, now: float) -> set[str]:
    """Return published intro points not present in `history` at `now`."""
    return set(published) - history.known(now)


class Decision(Enum):
    """Guard decision for a front on an observation cycle."""

    KEEP = "keep"
    ALERT_INTRO_RESET = "alert_intro_reset"
    DROP_SELF_REPORTED_MISMATCH = "drop_self_reported_mismatch"
    DROP_UNREPORTED_INTRO_POINTS = "drop_unreported_intro_points"
    DROP_DESCRIPTOR_FORK = "drop_descriptor_fork"
    DROP_INTRO_ANOMALY = "drop_intro_anomaly"


DROP_DECISIONS: frozenset[Decision] = frozenset(
    {
        Decision.DROP_SELF_REPORTED_MISMATCH,
        Decision.DROP_UNREPORTED_INTRO_POINTS,
        Decision.DROP_DESCRIPTOR_FORK,
        Decision.DROP_INTRO_ANOMALY,
    }
)


@dataclass
class _PeriodBaseline:
    max_rev: int | None = None
    seen_higher_intros: list[str] = field(default_factory=list)
    fork_streak: int = 0
    last_published: set[str] | None = None
    disjoint_candidate: frozenset[str] | None = None
    disjoint_stable_cycles: int = 0
    seen_disjoint_sets: list[frozenset[str]] = field(default_factory=list)

    def record_higher_intros(self, points: Iterable[str]) -> None:
        existing = set(self.seen_higher_intros)
        for p in points:
            ps = str(p)
            if ps not in existing:
                self.seen_higher_intros.append(ps)
                existing.add(ps)
        if len(self.seen_higher_intros) > 64:
            self.seen_higher_intros = self.seen_higher_intros[-64:]

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_rev": self.max_rev,
            "seen_higher_intros": list(self.seen_higher_intros),
            "fork_streak": self.fork_streak,
            "last_published": sorted(self.last_published) if self.last_published is not None else None,
            "disjoint_candidate": sorted(self.disjoint_candidate) if self.disjoint_candidate is not None else None,
            "disjoint_stable_cycles": self.disjoint_stable_cycles,
            "seen_disjoint_sets": [sorted(s) for s in self.seen_disjoint_sets],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> _PeriodBaseline:
        lp = data.get("last_published")
        dc = data.get("disjoint_candidate")
        return cls(
            max_rev=int(data["max_rev"]) if data.get("max_rev") is not None else None,
            seen_higher_intros=[str(x) for x in (data.get("seen_higher_intros") or [])][-64:],
            fork_streak=int(data.get("fork_streak", 0)),
            last_published=set(str(x) for x in lp) if isinstance(lp, list) else None,
            disjoint_candidate=frozenset(str(x) for x in dc) if isinstance(dc, list) else None,
            disjoint_stable_cycles=int(data.get("disjoint_stable_cycles", 0)),
            seen_disjoint_sets=[
                frozenset(str(x) for x in s)
                for s in (data.get("seen_disjoint_sets") or [])
                if isinstance(s, list)
            ][-8:],
        )


@dataclass
class _FrontState:
    history: IntroHistory
    has_health: bool = False
    last_health_at: float | None = None
    last_checked_at: str = ""
    unknown_streak: int = 0
    unknown_since_ts: float | None = None
    periods: dict[str, _PeriodBaseline] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "history": self.history.to_dict(),
            "has_health": self.has_health,
            "last_health_at": self.last_health_at,
            "last_checked_at": self.last_checked_at,
            "unknown_streak": self.unknown_streak,
            "unknown_since_ts": self.unknown_since_ts,
            "periods": {k: v.to_dict() for k, v in self.periods.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> _FrontState:
        periods_raw = data.get("periods") or {}
        periods = {
            str(k): _PeriodBaseline.from_dict(v)
            for k, v in periods_raw.items()
            if isinstance(v, dict)
        }
        return cls(
            history=IntroHistory.from_dict(data["history"]),
            has_health=bool(data.get("has_health", False)),
            last_health_at=float(data["last_health_at"]) if data.get("last_health_at") is not None else None,
            last_checked_at=str(data.get("last_checked_at", "")),
            unknown_streak=int(data.get("unknown_streak", 0)),
            unknown_since_ts=float(data["unknown_since_ts"]) if data.get("unknown_since_ts") is not None else None,
            periods=periods,
        )


_MAX_REPORTED_INTROS = 64


class DropDecider:
    """Stateful per-front drop policy for the Onionbalance guard (H1 + M1 + H-1).

    Combines:
    1. Balancer-independent checks (immune to compromised front `/status` spoofing):
       - Revision-counter regression with **unseen** intro points persisting for
         `persist_checks` cycles within the same blinded period -> DROP_DESCRIPTOR_FORK.
         Stale HSDir copies whose intro set was already seen at/before `max_rev` are ignored.
       - Active oscillation between disjoint intro sets within the same blinded period
         (real front vs rogue fighting over HSDirs) -> DROP_INTRO_ANOMALY.
       - Non-oscillating full intro-set replacement (e.g. legitimate Tor restart or flood
         rotation) advances baseline and emits ALERT_INTRO_RESET instead of permanently
         dropping healthy fronts.
    2. Bounded front health comparison when fresh `/status` is reachable (never auto-drops
       on unreachable/stale `/status` alone — M1 / M-2).
    """

    def __init__(self, persist_checks: int = 2, window_s: int = 3600) -> None:
        if persist_checks < 1:
            raise ValueError(f"persist_checks must be >= 1, got {persist_checks}")
        if window_s < 0:
            raise ValueError(f"window_s must be non-negative, got {window_s}")
        self.persist_checks = int(persist_checks)
        self.window_s = int(window_s)
        self._fronts: dict[str, _FrontState] = {}

    def _state(self, front: str) -> _FrontState:
        state = self._fronts.get(front)
        if state is None:
            state = _FrontState(history=IntroHistory(window_s=self.window_s), periods={})
            self._fronts[front] = state
        return state

    def to_dict(self) -> dict[str, Any]:
        return {
            "persist_checks": self.persist_checks,
            "window_s": self.window_s,
            "fronts": {k: v.to_dict() for k, v in self._fronts.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DropDecider:
        decider = cls(
            persist_checks=int(data.get("persist_checks", 2)),
            window_s=int(data.get("window_s", 3600)),
        )
        fronts_raw = data.get("fronts") or {}
        if isinstance(fronts_raw, dict):
            for fname, fdata in fronts_raw.items():
                if isinstance(fdata, dict):
                    decider._fronts[str(fname)] = _FrontState.from_dict(fdata)
        return decider

    def observe(
        self,
        front: str,
        health: dict | None,
        published: set[str] | None,
        now: float,
        *,
        rev: int | None = None,
        blinded_key: str = "",
        checked_ts: float | None = None,
        fetch_ts: float | None = None,
    ) -> Decision:
        """Observe one guard cycle for `front` and return a `Decision`."""
        state = self._state(front)
        now_f = float(now)

        # Extract bounded reported intro points from fresh health (if reachable) first,
        # ALWAYS prioritizing own_intro_points before recent_intro_points (N-1).
        # C5-L1 / C6-L1: only treat a reachable health snapshot as unverified when the front
        # could NOT read its own tor-public state (`own_read_ok is False`, or legacy caller with
        # `own_read_ok` absent and `selfcheck == "unknown"`). When `own_read_ok is True`, HSFETCH
        # failures still leave `own_intro_points` fresh and authoritative for stolen-key detection.
        fresh_reported: set[str] = set()
        health_status = ""
        own_read_ok: bool | None = None
        if health is not None:
            health_status = str(health.get("selfcheck", "")).strip().lower()
            if health_status == "mismatch":
                return Decision.DROP_SELF_REPORTED_MISMATCH
            if isinstance(health.get("own_read_ok"), bool):
                own_read_ok = health["own_read_ok"]
            bounded: list[str] = []
            seen_rep: set[str] = set()
            for field_name in ("own_intro_points", "recent_intro_points"):
                vals = health.get(field_name)
                if isinstance(vals, list):
                    for k in vals:
                        ks = str(k)
                        if ks and ks not in seen_rep:
                            bounded.append(ks)
                            seen_rep.add(ks)
                            if len(bounded) >= _MAX_REPORTED_INTROS:
                                break
                if len(bounded) >= _MAX_REPORTED_INTROS:
                    break
            fresh_reported = set(bounded)
            state.history.record(bounded, now_f)
            state.has_health = True
            state.last_health_at = now_f
        if health is None:
            health_verified = False
        elif own_read_ok is not None:
            health_verified = own_read_ok
        else:
            health_verified = health_status != "unknown"

        # --- 1. Balancer-independent cryptographic fork & oscillation detection (H1 / H-1) ---
        period_key = str(blinded_key or "")
        pb = state.periods.get(period_key)
        if pb is None:
            pb = _PeriodBaseline()
            state.periods[period_key] = pb
            # Bound period map to latest 3 blinded keys (prev/current/next).
            if len(state.periods) > 3:
                oldest = next(iter(state.periods))
                if oldest != period_key:
                    state.periods.pop(oldest, None)

        pub_set = set(published) if published else set()
        stale_hsdir_copy = False
        if rev is not None:
            if pb.max_rev is not None and rev < pb.max_rev:
                # Stale HSDir copy: lower rev whose intro points were already observed at/before max_rev.
                if pub_set and not pub_set.issubset(set(pb.seen_higher_intros)):
                    pb.fork_streak += 1
                    if pb.fork_streak >= self.persist_checks:
                        return Decision.DROP_DESCRIPTOR_FORK
                else:
                    pb.fork_streak = 0
                    stale_hsdir_copy = True
            else:
                pb.fork_streak = 0
                if pb.max_rev is None or rev > pb.max_rev:
                    pb.max_rev = rev
                if pub_set:
                    pb.record_higher_intros(pub_set)
        elif pub_set:
            pb.record_higher_intros(pub_set)

        alert_reset = False
        if pub_set and not stale_hsdir_copy:
            pub_frozen = frozenset(pub_set)
            if pb.last_published is None:
                pb.last_published = pub_set
            elif (
                len(pb.last_published) >= 2
                and len(pub_set) >= 2
                and pb.last_published.isdisjoint(pub_set)
            ):
                # Active oscillation back to a previously superseded disjoint set proves two
                # publishers are fighting over the HSDir ring -> DROP_INTRO_ANOMALY.
                if pub_frozen in pb.seen_disjoint_sets:
                    return Decision.DROP_INTRO_ANOMALY

                # Legitimate Tor restart reported by fresh /status: advance baseline & alert only.
                if health_verified and pub_set.issubset(fresh_reported):
                    old_frozen = frozenset(pb.last_published)
                    if old_frozen not in pb.seen_disjoint_sets:
                        pb.seen_disjoint_sets.append(old_frozen)
                        pb.seen_disjoint_sets = pb.seen_disjoint_sets[-8:]
                    pb.last_published = pub_set
                    pb.disjoint_candidate = None
                    pb.disjoint_stable_cycles = 0
                    alert_reset = True
                elif health is None:
                    # /status unreachable (e.g. under flood): never permanently drop on a
                    # non-oscillating intro-set reset. Track stability and advance baseline once stable.
                    if pb.disjoint_candidate == pub_frozen:
                        pb.disjoint_stable_cycles += 1
                    else:
                        pb.disjoint_candidate = pub_frozen
                        pb.disjoint_stable_cycles = 1
                    if pb.disjoint_stable_cycles >= max(3, self.persist_checks + 1):
                        old_frozen = frozenset(pb.last_published)
                        if old_frozen not in pb.seen_disjoint_sets:
                            pb.seen_disjoint_sets.append(old_frozen)
                            pb.seen_disjoint_sets = pb.seen_disjoint_sets[-8:]
                        pb.last_published = pub_set
                        pb.disjoint_candidate = None
                        pb.disjoint_stable_cycles = 0
                    alert_reset = True
                elif not health_verified:
                    # C6-L1: /status reachable but own_read_ok=False (tor-public restarting): alert
                    # without advancing baseline while reported lists exclude the new set.
                    alert_reset = True
                else:
                    # /status is reachable and verified, and does NOT report the new disjoint set:
                    # track candidate for oscillation detection and let section 2 drop via
                    # DROP_UNREPORTED_INTRO_POINTS once persist_checks is reached.
                    old_frozen = frozenset(pb.last_published)
                    if old_frozen not in pb.seen_disjoint_sets:
                        pb.seen_disjoint_sets.append(old_frozen)
                        pb.seen_disjoint_sets = pb.seen_disjoint_sets[-8:]
            else:
                pb.last_published = pub_set
                pb.disjoint_candidate = None
                pb.disjoint_stable_cycles = 0

        # --- 2. Front health comparison (M1 / M-2 / L-A / Low-1 / C5-L1 / C6-L1) ---
        if not health_verified or stale_hsdir_copy:
            # C6-L1: reset unknown_streak ONLY when /status is unreachable (health is None);
            # preserve streak across transient own_read_ok=False ticks so alternating ticks
            # cannot erase an active stolen-key detection streak.
            if health is None:
                state.unknown_streak = 0
                state.unknown_since_ts = None
            return Decision.ALERT_INTRO_RESET if alert_reset else Decision.KEEP

        if not state.has_health or published is None:
            return Decision.ALERT_INTRO_RESET if alert_reset else Decision.KEEP

        # L-A / Low-1 / C5-I2: ignore identical snapshots; the first unknown observation seeds
        # unknown_streak=1 and unknown_since_ts=obs_fetch_ts, and any subsequent increment toward
        # DROP_UNREPORTED_INTRO_POINTS requires a fresh snapshot taken AFTER unknown_since_ts.
        checked_at_tok = str(health.get("checked_at") or "").strip()
        same_snapshot = bool(checked_at_tok and state.last_checked_at and checked_at_tok == state.last_checked_at)
        if checked_at_tok:
            state.last_checked_at = checked_at_tok

        if unknown_points(published, state.history, now_f):
            obs_fetch_ts = fetch_ts if fetch_ts is not None else now_f
            if state.unknown_streak == 0:
                if not same_snapshot:
                    state.unknown_streak = 1
                    state.unknown_since_ts = obs_fetch_ts
            else:
                after_first_seen = (
                    checked_ts is None
                    or state.unknown_since_ts is None
                    or checked_ts > state.unknown_since_ts
                )
                if not same_snapshot and after_first_seen:
                    state.unknown_streak += 1
                    state.unknown_since_ts = obs_fetch_ts
            if state.unknown_streak >= self.persist_checks:
                return Decision.DROP_UNREPORTED_INTRO_POINTS
            return Decision.KEEP

        state.unknown_streak = 0
        state.unknown_since_ts = None
        return Decision.ALERT_INTRO_RESET if alert_reset else Decision.KEEP
