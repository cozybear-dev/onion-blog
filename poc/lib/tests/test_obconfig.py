"""Tests for pocblog.obconfig."""

from __future__ import annotations

import pytest
import yaml

from pocblog.obconfig import render_ob_config

ADDR_A = "wmilwokvqistssclrjdi5arzrctn6bznkwmosvfyobmyv2fc3idbpwyd.onion"
ADDR_B = "fp32xzad7wlnpd4n7jltrb3w3xyj23ppgsnuzhhkzlhbt5337aw2joad.onion"
ADDR_C = "u6uoeftsysttxeheyxtgdxssnhutmoo2y2rw6igh5ez4hpxaz4dap7ad.onion"


def test_render_ob_config_replaces_stale_instances() -> None:
    first = render_ob_config(
        "/run/ob/master.key",
        [("front1", ADDR_A), ("front2", ADDR_B)],
    )
    second = render_ob_config(
        "/run/ob/master.key",
        [("front1", ADDR_A), ("front2", ADDR_C)],
    )

    assert ADDR_B in first
    assert ADDR_C in second
    assert ADDR_B not in second

    parsed = yaml.safe_load(second)
    assert parsed == {
        "services": [
            {
                "key": "/run/ob/master.key",
                "instances": [
                    {"address": ADDR_A, "name": "front1"},
                    {"address": ADDR_C, "name": "front2"},
                ],
            }
        ]
    }


@pytest.mark.parametrize(
    "bad_addr",
    [
        "",
        "not-an-onion",
        "wmilwokvqistssclrjdi5arzrctn6bznkwmosvfyobmyv2fc3idbpwyd",  # missing .onion
        "a" * 55 + ".onion",  # too short
        "a" * 57 + ".onion",  # too long
        "0" * 56 + ".onion",  # invalid base32 digit 0
        "1" * 56 + ".onion",  # invalid base32 digit 1
        "8" * 56 + ".onion",  # invalid base32 digit 8
        "A" * 56 + ".onion",  # uppercase not allowed
        "a" * 16 + ".onion",  # v2 length
        ADDR_A + "\n",  # trailing newline
    ],
)
def test_render_ob_config_rejects_bad_address(bad_addr: str) -> None:
    with pytest.raises(ValueError):
        render_ob_config("/run/ob/master.key", [("front1", bad_addr)])


def test_render_ob_config_rejects_duplicate_name() -> None:
    with pytest.raises(ValueError):
        render_ob_config(
            "/run/ob/master.key",
            [("front1", ADDR_A), ("front1", ADDR_B)],
        )


def test_render_ob_config_rejects_empty_name_or_key() -> None:
    with pytest.raises(ValueError):
        render_ob_config("/run/ob/master.key", [("", ADDR_A)])
    with pytest.raises(ValueError):
        render_ob_config("", [("front1", ADDR_A)])


def test_render_ob_config_empty_instances() -> None:
    rendered = render_ob_config("/run/ob/master.key", [])
    parsed = yaml.safe_load(rendered)
    assert parsed == {
        "services": [
            {
                "key": "/run/ob/master.key",
                "instances": [],
            }
        ]
    }
