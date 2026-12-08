"""Unit tests for poc/reader/measure.py."""

from __future__ import annotations

from pathlib import Path

from measure import body_matches_markers, load_markers, make_isolation_creds


def test_isolation_creds_unique() -> None:
    creds = make_isolation_creds(1000)
    assert len(creds) == 1000
    assert len(set(creds)) == 1000
    for user, password in creds:
        assert isinstance(user, str) and len(user) > 0
        assert isinstance(password, str) and len(password) > 0
        assert len(user.encode("utf-8")) <= 255
        assert len(password.encode("utf-8")) <= 255


def test_marker_detection(tmp_path: Path) -> None:
    markers_file = tmp_path / "markers.txt"
    markers_file.write_text(
        "queue: You have been placed in a queue, awaiting forwarding to the platform.\n"
        "captcha: <title>DDOS Protection</title>\n",
        encoding="utf-8",
    )
    markers = load_markers(markers_file)
    assert len(markers) == 2

    queue_body = (
        "<!doctype html><html><body>"
        "<p>You have been placed in a queue, awaiting forwarding to the platform.</p>"
        "</body></html>"
    )
    captcha_body = (
        "<!doctype html><html><head><title>DDOS Protection</title></head>"
        "<body>Solve the captcha</body></html>"
    )
    unrelated_body = "<!doctype html><html><body><h1>Hello world</h1></body></html>"

    assert body_matches_markers(queue_body, markers) is True
    assert body_matches_markers(captcha_body, markers) is True
    assert body_matches_markers(unrelated_body, markers) is False
    assert body_matches_markers("", markers) is False
