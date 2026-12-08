#!/usr/bin/env python3
"""Scenario 1: No-flood baseline reachability, latency, and intro-point coverage."""

from __future__ import annotations

from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from endgame_cookie import fetch_past_captcha  # noqa: E402
from harness import (  # noqa: E402
    FRONTS,
    POC_DIR,
    front_own_intro_points,
    master_addr,
    master_intro_points,
    measure,
    scenario,
)
from pocblog.thresholds import PASS_SUCCESS_MIN  # noqa: E402


def _load_markers() -> list[bytes]:
    markers_path = POC_DIR / "endgame" / "markers.txt"
    markers: list[bytes] = []
    for raw in markers_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or ":" not in line:
            continue
        _, val = line.split(":", 1)
        val = val.strip()
        if val:
            markers.append(val.encode("utf-8"))
    return markers


def main() -> None:
    with scenario("s1_baseline") as data:
        master = master_addr()
        data["master_address"] = master

        # 1. Measure 50 fresh-reader attempts against the master onion address.
        summary = measure(master, attempts=50, concurrency=5)
        data["summary"] = summary.to_dict()
        assert summary.success_rate >= PASS_SUCCESS_MIN, (
            f"baseline success_rate {summary.success_rate:.3f} < {PASS_SUCCESS_MIN:.2f} "
            f"({summary.successes}/{summary.attempts})"
        )
        assert summary.median_s is not None, "baseline median_s is None"

        # 2. Fetch index HTML past EndGame captcha via reader and verify it is the blog index.
        body = fetch_past_captcha(master, "/", via="reader")
        body_lower = body.lower()
        assert b"<html" in body_lower, f"master index response did not look like HTML: {body[:200]!r}"
        assert b"poc site" in body_lower or b"first placeholder post" in body_lower, (
            f"master index response missing expected site content: {body[:200]!r}"
        )
        for marker in _load_markers():
            assert marker not in body, f"master index response still contained EndGame marker {marker!r}"
        data["index_bytes"] = len(body)

        # 3. Verify master descriptor includes >= 1 intro point from every front (front1..front4).
        master_pts: set[str] = set()
        per_front_counts: dict[str, int] = {}
        own_counts: dict[str, int] = {}

        for attempt in range(1, 4):
            master_pts = master_intro_points(master, via="reader")
            own_by_front = {f: front_own_intro_points(f) for f in FRONTS}
            per_front_counts = {f: len(master_pts & own_by_front[f]) for f in FRONTS}
            own_counts = {f: len(own_by_front[f]) for f in FRONTS}
            if all(c >= 1 for c in per_front_counts.values()):
                break
            if attempt < 3:
                time.sleep(10)

        data["intro_points_total"] = len(master_pts)
        data["intro_points_by_front"] = per_front_counts
        data["own_intro_points_by_front"] = own_counts

        missing = [f for f, count in per_front_counts.items() if count < 1]
        assert not missing, (
            f"master descriptor missing intro points from {missing}: "
            f"by_front={per_front_counts}, total={len(master_pts)}, own={own_counts}"
        )


if __name__ == "__main__":
    main()
