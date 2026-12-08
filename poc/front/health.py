#!/usr/bin/env python3
"""Front local health HTTP server bound strictly to 127.0.0.1:8081."""

from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from typing import Any

from pocblog.bundle import current_version
from pocblog.safefs import V3_ONION_RE, read_onion_hostname_safe

SELFCHECK_PATH = Path("/run/onion/selfcheck.json")
HOSTNAME_PATH = Path("/run/onion/instance/hostname")
SITE_DIR = Path("/var/lib/poc/site")


def build_status_payload(
    selfcheck_path: Path = SELFCHECK_PATH,
    hostname_path: Path = HOSTNAME_PATH,
    site_dir: Path = SITE_DIR,
) -> dict[str, Any]:
    instance_address = ""
    blinded_key = ""
    own_intro_points: list[str] = []
    recent_intro_points: list[str] = []
    own_read_ok: bool | None = None
    selfcheck = "unknown"
    checked_at: str | None = None

    if selfcheck_path.is_file():
        try:
            raw = json.loads(selfcheck_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                cand_addr = str(raw.get("instance_address") or "").strip().lower()
                if V3_ONION_RE.fullmatch(cand_addr):
                    instance_address = cand_addr
                blinded_key = str(raw.get("blinded_key") or "")
                own_raw = raw.get("own_intro_points")
                if isinstance(own_raw, list):
                    own_intro_points = [str(p) for p in own_raw]
                recent_raw = raw.get("recent_intro_points")
                if isinstance(recent_raw, list):
                    recent_intro_points = [str(p) for p in recent_raw]
                if isinstance(raw.get("own_read_ok"), bool):
                    own_read_ok = raw["own_read_ok"]
                sc_val = str(raw.get("selfcheck") or "unknown")
                if sc_val in {"ok", "mismatch", "unknown"}:
                    selfcheck = sc_val
                ca = raw.get("checked_at")
                checked_at = str(ca) if ca is not None else None
        except (OSError, json.JSONDecodeError, ValueError):
            pass

    if not instance_address:
        # C6-M1: never follow symlinks or emit non-v3-onion content from Tor-owned hostname file.
        instance_address = read_onion_hostname_safe(hostname_path)

    try:
        bundle_version = current_version(site_dir)
    except (OSError, ValueError):
        bundle_version = 0

    out: dict[str, Any] = {
        "instance_address": instance_address,
        "blinded_key": blinded_key,
        "own_intro_points": own_intro_points,
        "recent_intro_points": recent_intro_points,
        "selfcheck": selfcheck,
        "checked_at": checked_at,
        "bundle_version": bundle_version,
    }
    if own_read_ok is not None:
        out["own_read_ok"] = own_read_ok
    return out


class HealthHandler(BaseHTTPRequestHandler):
    selfcheck_path: Path = SELFCHECK_PATH
    hostname_path: Path = HOSTNAME_PATH
    site_dir: Path = SITE_DIR

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress HTTP access logs per design constraints.
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/status":
            body = b'{"error":"not_found"}\n'
            self.send_response(HTTPStatus.NOT_FOUND)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        payload = build_status_payload(
            selfcheck_path=self.selfcheck_path,
            hostname_path=self.hostname_path,
            site_dir=self.site_dir,
        )
        body = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Front /status HTTP endpoint")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8081)
    parser.add_argument("--selfcheck", type=Path, default=SELFCHECK_PATH)
    parser.add_argument("--hostname", type=Path, default=HOSTNAME_PATH)
    parser.add_argument("--site-dir", type=Path, default=SITE_DIR)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    class BoundHandler(HealthHandler):
        selfcheck_path = args.selfcheck
        hostname_path = args.hostname
        site_dir = args.site_dir

    server = ThreadingHTTPServer((args.host, args.port), BoundHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
