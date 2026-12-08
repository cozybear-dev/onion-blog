"""Tests for pocblog.introcheck."""

from __future__ import annotations

import pytest

from pocblog.introcheck import (
    Decision,
    DropDecider,
    IntroHistory,
    unknown_points,
)


def test_history_window_expires_points() -> None:
    hist = IntroHistory(window_s=3600)
    hist.record(["k1", "k2"], now=1000.0)
    assert hist.known(now=1000.0) == {"k1", "k2"}
    assert hist.known(now=4600.0) == {"k1", "k2"}

    hist.record(["k3"], now=2000.0)
    assert hist.known(now=4601.0) == {"k3"}
    assert hist.known(now=5600.0) == {"k3"}
    assert hist.known(now=5601.0) == set()


def test_history_json_roundtrip() -> None:
    hist = IntroHistory(window_s=1800)
    hist.record(["a", "b"], now=100.0)
    hist.record(["c"], now=500.0)

    restored = IntroHistory.from_json(hist.to_json())
    assert restored.window_s == 1800
    assert restored.known(now=1900.0) == {"a", "b", "c"}
    assert restored.known(now=1901.0) == {"c"}


def test_unknown_points_diff() -> None:
    hist = IntroHistory(window_s=3600)
    hist.record(["a", "b"], now=100.0)
    assert unknown_points({"a", "b"}, hist, now=200.0) == set()
    assert unknown_points({"a", "b", "rogue"}, hist, now=200.0) == {"rogue"}


def test_selfcheck_mismatch_drops_immediately() -> None:
    decider = DropDecider(persist_checks=2, window_s=3600)
    health = {
        "instance_address": "a" * 56 + ".onion",
        "own_intro_points": ["k1", "k2", "k3"],
        "recent_intro_points": ["k1", "k2", "k3"],
        "selfcheck": "mismatch",
        "checked_at": 100.0,
        "bundle_version": 1,
    }
    decision = decider.observe("front1", health=health, published={"k1", "k2", "k3"}, now=100.0)
    assert decision is Decision.DROP_SELF_REPORTED_MISMATCH


def test_timeouts_alone_never_drop() -> None:
    decider = DropDecider(persist_checks=2, window_s=3600)
    initial_health = {
        "own_intro_points": ["k1", "k2", "k3"],
        "recent_intro_points": ["k1", "k2", "k3"],
        "selfcheck": "ok",
    }
    assert (
        decider.observe("front1", health=initial_health, published={"k1", "k2", "k3"}, now=1000.0)
        is Decision.KEEP
    )

    # 100 consecutive health timeouts spanning > window_s with published subset of known
    for i in range(1, 101):
        decision = decider.observe(
            "front1",
            health=None,
            published={"k1", "k2"},
            now=1000.0 + i * 60.0,
        )
        assert decision is Decision.KEEP


def test_no_drop_before_first_health_report() -> None:
    decider = DropDecider(persist_checks=2, window_s=3600)
    for i in range(5):
        decision = decider.observe(
            "front1",
            health=None,
            published={"x1", "x2", "x3"},
            now=100.0 + i * 60.0,
        )
        assert decision is Decision.KEEP


def test_unknown_points_must_persist_two_checks() -> None:
    decider = DropDecider(persist_checks=2, window_s=3600)
    health = {
        "own_intro_points": ["k1", "k2", "k3"],
        "recent_intro_points": ["k1", "k2", "k3"],
        "selfcheck": "ok",
    }
    assert (
        decider.observe("front1", health=health, published={"k1", "k2", "k3"}, now=100.0)
        is Decision.KEEP
    )

    # First check with an unreported intro point -> KEEP
    assert (
        decider.observe("front1", health=health, published={"k1", "k2", "k4"}, now=160.0)
        is Decision.KEEP
    )
    # Second consecutive check -> DROP_UNREPORTED_INTRO_POINTS
    assert (
        decider.observe("front1", health=health, published={"k1", "k2", "k4"}, now=220.0)
        is Decision.DROP_UNREPORTED_INTRO_POINTS
    )


def test_rotation_reported_in_time_keeps() -> None:
    decider = DropDecider(persist_checks=2, window_s=3600)
    health_1 = {
        "own_intro_points": ["k1", "k2", "k3"],
        "recent_intro_points": ["k1", "k2", "k3"],
        "selfcheck": "ok",
    }
    assert (
        decider.observe("front1", health=health_1, published={"k1", "k2", "k3"}, now=100.0)
        is Decision.KEEP
    )

    # Published descriptor briefly leads front's report with new point k4
    assert (
        decider.observe("front1", health=health_1, published={"k1", "k2", "k4"}, now=160.0)
        is Decision.KEEP
    )

    # Next health report includes k4 -> KEEP and counter resets
    health_2 = {
        "own_intro_points": ["k1", "k2", "k4"],
        "recent_intro_points": ["k1", "k2", "k3", "k4"],
        "selfcheck": "ok",
    }
    assert (
        decider.observe("front1", health=health_2, published={"k1", "k2", "k4"}, now=220.0)
        is Decision.KEEP
    )

    # Confirm streak reset: a new transient point k5 must again be KEEP on 1st check
    assert (
        decider.observe("front1", health=health_2, published={"k1", "k2", "k5"}, now=280.0)
        is Decision.KEEP
    )


def test_front_gone_non_oscillating_disjoint_alerts_without_drop() -> None:
    """H-1 / M1: unreachable /status with a single non-oscillating intro-set reset must NOT permanently drop."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    health = {
        "own_intro_points": ["k1", "k2", "k3"],
        "recent_intro_points": ["k1", "k2", "k3"],
        "selfcheck": "ok",
    }
    assert (
        decider.observe("front1", health=health, published={"k1", "k2", "k3"}, now=100.0)
        is Decision.KEEP
    )

    # Under flood (/status unreachable), Tor restarts and publishes a stable new intro set -> ALERT_INTRO_RESET, never drop
    assert (
        decider.observe("front1", health=None, published={"x1", "x2", "x3"}, now=160.0)
        is Decision.ALERT_INTRO_RESET
    )
    assert (
        decider.observe("front1", health=None, published={"x1", "x2", "x3"}, now=220.0)
        is Decision.ALERT_INTRO_RESET
    )
    assert (
        decider.observe("front1", health=None, published={"x1", "x2", "x3"}, now=280.0)
        is Decision.ALERT_INTRO_RESET
    )
    # Once baseline advances after 3 stable cycles, continuing on {x1,x2,x3} is KEEP.
    assert (
        decider.observe("front1", health=None, published={"x1", "x2", "x3"}, now=340.0)
        is Decision.KEEP
    )


def test_stale_hsdir_lower_rev_copy_never_drops() -> None:
    """H-1 / L-A: stale HSDir serving an older rev (even >1h after history expiry) must NOT drop."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    h1 = {"own_intro_points": ["k1", "k2", "k3"], "recent_intro_points": ["k1", "k2", "k3"], "selfcheck": "ok", "checked_at": "2026-12-02T00:00:00Z"}
    assert decider.observe("front1", health=h1, published={"k1", "k2", "k3"}, now=100.0, rev=1500, blinded_key="bk1") is Decision.KEEP
    h2 = {"own_intro_points": ["k2", "k3", "k4"], "recent_intro_points": ["k2", "k3", "k4"], "selfcheck": "ok", "checked_at": "2026-12-02T02:00:00Z"}
    assert decider.observe("front1", health=h2, published={"k2", "k3", "k4"}, now=7300.0, rev=2000, blinded_key="bk1") is Decision.KEEP
    # Stale HSDir returns rev=1500 with k1 (>1h expired from history, but already seen at rev<=max_rev) -> KEEP!
    assert decider.observe("front1", health=h2, published={"k1", "k2", "k3"}, now=7360.0, rev=1500, blinded_key="bk1") is Decision.KEEP
    h3 = {"own_intro_points": ["k2", "k3", "k4"], "recent_intro_points": ["k2", "k3", "k4"], "selfcheck": "ok", "checked_at": "2026-12-02T02:01:00Z"}
    assert decider.observe("front1", health=h3, published={"k1", "k2", "k3"}, now=7420.0, rev=1500, blinded_key="bk1") is Decision.KEEP


def test_unchanged_checked_at_snapshot_does_not_double_count_unknowns() -> None:
    """L-A: lagging /status with identical checked_at must not increment unknown_streak twice."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    h = {"own_intro_points": ["k1", "k2", "k3"], "recent_intro_points": ["k1", "k2", "k3"], "selfcheck": "ok", "checked_at": "2026-12-02T00:01:00Z"}
    assert decider.observe("front1", health=h, published={"k1", "k2", "k3"}, now=100.0) is Decision.KEEP
    # Same checked_at snapshot on two consecutive guard ticks while selfcheck hasn't refreshed yet:
    assert decider.observe("front1", health=h, published={"k1", "k2", "k4"}, now=155.0) is Decision.KEEP
    assert decider.observe("front1", health=h, published={"k1", "k2", "k4"}, now=210.0) is Decision.KEEP


def test_legitimate_tor_restart_with_fresh_health_advances_baseline() -> None:
    """H-1: honest tor-public restart ({a,b,c} -> {x,y,z} with fresh honest health) alerts & keeps."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    h1 = {"own_intro_points": ["a1", "a2", "a3"], "recent_intro_points": ["a1", "a2", "a3"], "selfcheck": "ok"}
    h2 = {"own_intro_points": ["x1", "x2", "x3"], "recent_intro_points": ["x1", "x2", "x3"], "selfcheck": "ok"}
    assert decider.observe("front1", health=h1, published={"a1", "a2", "a3"}, now=100.0, rev=10, blinded_key="bk1") is Decision.KEEP
    assert decider.observe("front1", health=h2, published={"x1", "x2", "x3"}, now=160.0, rev=11, blinded_key="bk1") is Decision.ALERT_INTRO_RESET
    assert decider.observe("front1", health=h2, published={"x1", "x2", "x3"}, now=220.0, rev=12, blinded_key="bk1") is Decision.KEEP


def test_descriptor_fork_with_unseen_intros_persisting_drops_even_if_spoofed() -> None:
    """H-1: lower-rev fork introducing UNSEEN intro points persisting 2 checks drops even with spoofed health."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    spoofed = {
        "own_intro_points": ["k1", "k2", "k3", "r1", "r2", "r3"],
        "recent_intro_points": ["k1", "k2", "k3", "r1", "r2", "r3"],
        "selfcheck": "ok",
    }
    assert (
        decider.observe("front1", health=spoofed, published={"k1", "k2", "k3"}, now=100.0, rev=200, blinded_key="bk1")
        is Decision.KEEP
    )
    # First lower-rev unseen fork -> must persist (KEEP / ALERT on 1st check)
    d1 = decider.observe("front1", health=spoofed, published={"r1", "r2", "r3"}, now=160.0, rev=199, blinded_key="bk1")
    assert d1 in {Decision.KEEP, Decision.ALERT_INTRO_RESET}
    # Second consecutive lower-rev unseen fork -> DROP_DESCRIPTOR_FORK!
    assert (
        decider.observe("front1", health=spoofed, published={"r1", "r2", "r3"}, now=220.0, rev=198, blinded_key="bk1")
        is Decision.DROP_DESCRIPTOR_FORK
    )


def test_oscillating_disjoint_hijack_drops_even_with_spoofed_health() -> None:
    """H-1: active oscillation between two disjoint intro sets ({k} -> {r} -> {k}) drops even if spoofed."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    spoofed = {
        "own_intro_points": ["k1", "k2", "k3", "r1", "r2", "r3"],
        "recent_intro_points": ["k1", "k2", "k3", "r1", "r2", "r3"],
        "selfcheck": "ok",
    }
    assert decider.observe("front1", health=spoofed, published={"k1", "k2", "k3"}, now=100.0, rev=10, blinded_key="bk1") is Decision.KEEP
    assert decider.observe("front1", health=spoofed, published={"r1", "r2", "r3"}, now=160.0, rev=11, blinded_key="bk1") is Decision.ALERT_INTRO_RESET
    assert decider.observe("front1", health=spoofed, published={"k1", "k2", "k3"}, now=220.0, rev=12, blinded_key="bk1") is Decision.DROP_INTRO_ANOMALY


def test_decider_state_persists_across_restarts() -> None:
    """H-1: DropDecider serialization preserves max_rev and period baselines across restarts."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    h = {"own_intro_points": ["k1", "k2", "k3"], "recent_intro_points": ["k1", "k2", "k3"], "selfcheck": "ok"}
    assert decider.observe("front1", health=h, published={"k1", "k2", "k3"}, now=100.0, rev=500, blinded_key="bk1") is Decision.KEEP
    restored = DropDecider.from_dict(decider.to_dict())
    # Stale rev=400 with same intros -> KEEP
    assert restored.observe("front1", health=h, published={"k1", "k2", "k3"}, now=160.0, rev=400, blinded_key="bk1") is Decision.KEEP
    # Unseen lower-rev fork persisting 2 cycles -> DROP_DESCRIPTOR_FORK
    restored.observe("front1", health=h, published={"r1", "r2", "r3"}, now=220.0, rev=450, blinded_key="bk1")
    assert restored.observe("front1", health=h, published={"r1", "r2", "r3"}, now=280.0, rev=451, blinded_key="bk1") is Decision.DROP_DESCRIPTOR_FORK


def test_flood_unreachable_health_with_normal_rotation_never_drops() -> None:
    """M1: unreachable /status under flood must not auto-drop during normal 1-by-1 intro rotation."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    h1 = {"own_intro_points": ["k1", "k2", "k3"], "recent_intro_points": ["k1", "k2", "k3"], "selfcheck": "ok"}
    assert decider.observe("front1", health=h1, published={"k1", "k2", "k3"}, now=100.0) is Decision.KEEP
    assert decider.observe("front1", health=None, published={"k1", "k2", "k4"}, now=5000.0) is Decision.KEEP
    assert decider.observe("front1", health=None, published={"k1", "k4", "k5"}, now=5060.0) is Decision.KEEP
    assert decider.observe("front1", health=None, published={"k4", "k5", "k6"}, now=5120.0) is Decision.KEEP


def test_published_none_never_drops() -> None:
    decider = DropDecider(persist_checks=2, window_s=3600)
    health = {
        "own_intro_points": ["k1", "k2", "k3"],
        "recent_intro_points": ["k1", "k2", "k3"],
        "selfcheck": "ok",
    }
    assert (
        decider.observe("front1", health=health, published={"k1", "k2", "k3"}, now=100.0)
        is Decision.KEEP
    )
    assert decider.observe("front1", health=None, published=None, now=160.0) is Decision.KEEP
    assert decider.observe("front1", health=None, published=None, now=220.0) is Decision.KEEP


def test_fronts_are_tracked_independently() -> None:
    decider = DropDecider(persist_checks=2, window_s=3600)
    h1 = {"own_intro_points": ["a1"], "recent_intro_points": ["a1"], "selfcheck": "ok"}
    h2 = {"own_intro_points": ["b1"], "recent_intro_points": ["b1"], "selfcheck": "ok"}

    assert decider.observe("front1", health=h1, published={"a1"}, now=100.0) is Decision.KEEP
    assert decider.observe("front2", health=h2, published={"b1"}, now=100.0) is Decision.KEEP

    # front1 gets unknown points twice; front2 stays clean
    assert decider.observe("front1", health=h1, published={"rogue"}, now=160.0) is Decision.KEEP
    assert decider.observe("front2", health=h2, published={"b1"}, now=160.0) is Decision.KEEP
    assert (
        decider.observe("front1", health=h1, published={"rogue"}, now=220.0)
        is Decision.DROP_UNREPORTED_INTRO_POINTS
    )
    assert decider.observe("front2", health=h2, published={"b1"}, now=220.0) is Decision.KEEP


def test_n1_sustained_flood_many_recent_intros_keeps_own_points() -> None:
    """N-1: >12 recent intro points where active own_intro_points sort after pos 12 must NOT false-drop."""
    hist = IntroHistory(window_s=3600)
    # Record 17 older alphabetically-early keys, then 3 newest alphabetically-late keys
    for i in range(17):
        hist.record([f"a{i:02d}"], now=100.0 + i)
    hist.record(["z01", "z02", "z03"], now=200.0)
    ordered = hist.known_ordered(now=200.0)
    assert ordered[:3] == ["z01", "z02", "z03"]

    decider = DropDecider(persist_checks=2, window_s=3600)
    # Even if recent_intro_points were alphabetically sorted (a00..a16 first), own_intro_points are ingested first!
    health = {
        "own_intro_points": ["z01", "z02", "z03"],
        "recent_intro_points": sorted(ordered),
        "selfcheck": "ok",
        "checked_at": "2026-12-02T00:05:00Z",
    }
    assert decider.observe("front1", health=health, published={"z01", "z02", "z03"}, now=200.0) is Decision.KEEP
    health2 = dict(health, checked_at="2026-12-02T00:06:00Z")
    assert decider.observe("front1", health=health2, published={"z01", "z02", "z03"}, now=260.0) is Decision.KEEP


def test_low1_pre_fetch_checked_at_does_not_double_increment_unknown_streak() -> None:
    """Low-1: a /status snapshot recorded BEFORE published was fetched must not advance unknown_streak past 1."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    h0 = {"own_intro_points": ["k1", "k2", "k3"], "recent_intro_points": ["k1", "k2", "k3"], "selfcheck": "ok", "checked_at": "2026-12-02T00:00:00Z"}
    assert decider.observe("front1", health=h0, published={"k1", "k2", "k3"}, now=100.0, checked_ts=100.0, fetch_ts=100.0) is Decision.KEEP

    # First unknown k4 fetched at fetch_ts=160.0; front's health was computed earlier at checked_ts=150.0 -> streak=1 (KEEP)
    h1 = dict(h0, checked_at="2026-12-02T00:00:50Z")
    assert decider.observe("front1", health=h1, published={"k1", "k2", "k4"}, now=160.0, checked_ts=150.0, fetch_ts=160.0) is Decision.KEEP

    # Second tick: health checked_at changed slightly to 155.0 (still <= unknown_since_ts=160.0!) -> must stay KEEP
    h2 = dict(h0, checked_at="2026-12-02T00:00:55Z")
    assert decider.observe("front1", health=h2, published={"k1", "k2", "k4"}, now=220.0, checked_ts=155.0, fetch_ts=220.0) is Decision.KEEP

    # Third tick: health checked_ts=210.0 (> unknown_since_ts=160.0) STILL doesn't know k4 -> now DROP!
    h3 = dict(h0, checked_at="2026-12-02T00:01:50Z")
    assert (
        decider.observe("front1", health=h3, published={"k1", "k2", "k4"}, now=280.0, checked_ts=210.0, fetch_ts=280.0)
        is Decision.DROP_UNREPORTED_INTRO_POINTS
    )


def test_c5_l1_selfcheck_unknown_never_triggers_unreported_drop() -> None:
    """C5-L1: selfcheck='unknown' (e.g., tor-public crash-loop) must NEVER trigger DROP_UNREPORTED_INTRO_POINTS."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    h_ok = {
        "own_intro_points": ["k1", "k2", "k3"],
        "recent_intro_points": ["k1", "k2", "k3"],
        "selfcheck": "ok",
        "checked_at": "2026-12-02T00:00:00Z",
    }
    assert decider.observe("front1", health=h_ok, published={"k1", "k2", "k3"}, now=100.0, checked_ts=100.0, fetch_ts=100.0) is Decision.KEEP

    # tor-public crash-loops and rotates intros while selfcheck reports status="unknown" with stale lists
    for i in range(1, 5):
        h_unk = {
            "own_intro_points": ["k1", "k2", "k3"],
            "recent_intro_points": ["k1", "k2", "k3"],
            "selfcheck": "unknown",
            "checked_at": f"2026-12-02T00:0{i}:00Z",
        }
        d = decider.observe(
            "front1",
            health=h_unk,
            published={"n1", "n2", "n3"},
            now=100.0 + i * 60.0,
            checked_ts=100.0 + i * 60.0,
            fetch_ts=100.0 + i * 60.0,
        )
        assert d in {Decision.KEEP, Decision.ALERT_INTRO_RESET}, f"unexpected drop on selfcheck=unknown: {d}"


def test_c6_l1_hsfetch_unknown_with_own_read_ok_still_drops_rogue_and_preserves_streak() -> None:
    """C6-L1: HSFETCH failure (selfcheck='unknown' with own_read_ok=True) still drops rogue; own_read_ok=False preserves streak."""
    decider = DropDecider(persist_checks=2, window_s=3600)
    h_ok = {
        "own_intro_points": ["k1", "k2", "k3"],
        "recent_intro_points": ["k1", "k2", "k3"],
        "own_read_ok": True,
        "selfcheck": "ok",
        "checked_at": "2026-12-02T00:00:00Z",
    }
    assert decider.observe("front1", health=h_ok, published={"k1", "k2", "k3"}, now=100.0, checked_ts=100.0, fetch_ts=100.0) is Decision.KEEP

    # Tick 1: rogue publishes {r1,r2,r3}, front selfcheck='ok' (own_read_ok=True) -> streak=1 (KEEP)
    h1 = dict(h_ok, checked_at="2026-12-02T00:01:00Z")
    assert decider.observe("front1", health=h1, published={"r1", "r2", "r3"}, now=160.0, checked_ts=160.0, fetch_ts=160.0) is Decision.KEEP

    # Interleaved unverified tick (own_read_ok=False) must NOT reset streak or advance baseline
    h_unv = dict(h_ok, own_read_ok=False, selfcheck="unknown", checked_at="2026-12-02T00:01:30Z")
    assert decider.observe("front1", health=h_unv, published={"r1", "r2", "r3"}, now=190.0, checked_ts=190.0, fetch_ts=190.0) is Decision.ALERT_INTRO_RESET

    # Tick 2: front's own HSFETCH fails (selfcheck='unknown') BUT own_read_ok=True -> streak reaches 2 -> DROP!
    h2 = dict(h_ok, own_read_ok=True, selfcheck="unknown", checked_at="2026-12-02T00:02:00Z")
    assert (
        decider.observe("front1", health=h2, published={"r1", "r2", "r3"}, now=220.0, checked_ts=220.0, fetch_ts=220.0)
        is Decision.DROP_UNREPORTED_INTRO_POINTS
    )
