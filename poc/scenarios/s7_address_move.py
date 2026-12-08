#!/usr/bin/env python3
"""Scenario 7: Address move to backup onion on balancer-b and forged-statement hijack test."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from endgame_cookie import fetch_past_captcha  # noqa: E402
from harness import (  # noqa: E402
    FRONTS,
    RUNBOOKS_DIR,
    compose,
    dexec,
    fetch_intro_points,
    front_own_intro_points,
    front_status,
    master_addr,
    master_intro_points,
    scenario,
    sh,
    wait_next_slot,
    wait_until,
)

_VERIFY_STATEMENT_IN_READER_SCRIPT = r"""
import json
import sys
import tempfile
from pathlib import Path
from pocblog.statement import StatementError, verify_statement

raw = sys.stdin.buffer.read()
with tempfile.NamedTemporaryFile(prefix="stmt-", suffix=".asc", delete=False) as tf:
    tf.write(raw)
    asc_path = Path(tf.name)

try:
    st = verify_statement(asc_path, Path("/home/reader/identity.gpg"))
    print(
        json.dumps(
            {
                "ok": True,
                "issued": st.issued,
                "current": st.current,
                "backup": st.backup,
                "supersedes": st.supersedes,
            },
            sort_keys=True,
        )
    )
except StatementError as exc:
    print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
    sys.exit(2)
finally:
    asc_path.unlink(missing_ok=True)
"""

_MAKE_FORGED_STATEMENT_SCRIPT = r"""
import os
import secrets
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from pocblog.statement import Statement, render_statement

old_master = sys.argv[1].strip().lower()
new_master = sys.argv[2].strip().lower()

alphabet = "abcdefghijklmnopqrstuvwxyz234567"
def rand_onion(avoid):
    while True:
        cand = "".join(secrets.choice(alphabet) for _ in range(56)) + ".onion"
        if cand not in avoid:
            return cand

rogue_current = rand_onion({old_master, new_master})
rogue_backup = rand_onion({old_master, new_master, rogue_current})
issued = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
st = Statement(
    issued=issued,
    current=rogue_current,
    backup=rogue_backup,
    supersedes=old_master,
)
rendered = render_statement(st)

with tempfile.TemporaryDirectory(prefix="attacker-gpg-") as gpghome:
    os.chmod(gpghome, 0o700)
    env = os.environ.copy()
    env["GNUPGHOME"] = gpghome
    subprocess.run(
        [
            "gpg",
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            "Attacker <attacker@invalid>",
            "ed25519",
            "default",
            "never",
        ],
        env=env,
        check=True,
        capture_output=True,
    )
    signed = subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--clearsign",
        ],
        input=rendered.encode("utf-8"),
        env=env,
        check=True,
        capture_output=True,
    )
    sys.stdout.buffer.write(signed.stdout)
    sys.stdout.buffer.flush()
"""

_ROGUE_HIJACK_READY_SCRIPT = r"""
import json
from pathlib import Path
from stem.control import Controller
from pocblog.descriptors import intro_auth_keys

hn_path = Path("/run/onion/instance/hostname")
if not hn_path.is_file() or hn_path.stat().st_size == 0:
    print(json.dumps({"ready": False}))
    raise SystemExit(0)

addr = hn_path.read_text(encoding="utf-8").strip().lower()
addr_no_suffix = addr[:-6] if addr.endswith(".onion") else addr
with Controller.from_port(address="127.0.0.1", port=9051) as ctrl:
    ctrl.authenticate()
    phase = ctrl.get_info("status/bootstrap-phase")
    if "PROGRESS=100" not in phase:
        print(json.dumps({"ready": False, "phase": phase}))
        raise SystemExit(0)
    desc = ctrl.get_info(f"hs/service/desc/id/{addr_no_suffix}")
    keys = sorted(intro_auth_keys(desc, addr))
    print(json.dumps({"ready": bool(keys), "instance": addr, "intro_points": keys}))
"""


def _stop_rogue() -> None:
    compose("rm", "-sf", "rogue", profiles=("rogue",), check=False, timeout=60)


def _check_all_fronts_in_master(addr: str) -> tuple[bool, dict[str, int], int]:
    try:
        m_pts = master_intro_points(addr=addr, via="reader", retries=1, timeout_s=30.0)
    except Exception:
        return False, {}, 0
    by_front: dict[str, int] = {}
    for front in FRONTS:
        candidates: set[str] = set()
        try:
            candidates |= front_own_intro_points(front)
        except Exception:
            pass
        # During Tor v3's time-period overlap window (H2 fix keeps selfcheck from laundering
        # desc_next into own_intro_points), Onionbalance may publish desc_next intro points.
        # Attribute those by also checking the front's published instance descriptor.
        if not (candidates & m_pts):
            try:
                inst_addr = (
                    dexec(front, ["cat", "/run/onion/instance/hostname"], timeout=15)
                    .decode("utf-8", errors="replace")
                    .strip()
                    .lower()
                )
                if inst_addr.endswith(".onion"):
                    candidates |= fetch_intro_points(inst_addr, via="reader", retries=1, timeout_s=20.0)
            except Exception:
                pass
        by_front[front] = len(candidates & m_pts)
    ok = bool(m_pts) and all(by_front.get(f, 0) >= 1 for f in FRONTS)
    return ok, by_front, len(m_pts)


def _verify_statement_in_reader(asc_bytes: bytes) -> tuple[int, str, str]:
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(RUNBOOKS_DIR.parent / "compose.yaml"),
            "exec",
            "-T",
            "reader",
            "python3",
            "-c",
            _VERIFY_STATEMENT_IN_READER_SCRIPT,
        ],
        input=asc_bytes,
        capture_output=True,
        timeout=30,
        check=False,
    )
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace").strip(),
        proc.stderr.decode("utf-8", errors="replace").strip(),
    )


def _reader_newnym() -> None:
    dexec(
        "reader",
        [
            "python3",
            "-c",
            "from stem.control import Controller; from stem import Signal; "
            "c=Controller.from_port('127.0.0.1', 9059); c.authenticate(); c.signal(Signal.NEWNYM); c.close()",
        ],
        timeout=20,
        check=False,
    )


def _fetch_plain_over_reader_tor(addr: str, path: str, timeout_s: float = 120.0) -> bytes:
    url = f"http://{addr}{path}"
    deadline = time.monotonic() + timeout_s
    attempt = 0
    last_err = ""
    while time.monotonic() < deadline:
        attempt += 1
        if attempt == 1 or attempt % 3 == 0:
            _reader_newnym()
            time.sleep(2)
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(RUNBOOKS_DIR.parent / "compose.yaml"),
                "exec",
                "-T",
                "reader",
                "curl",
                "-sS",
                "--fail",
                "--max-time",
                "30",
                "--proxy",
                f"socks5h://hijack{attempt}:p@127.0.0.1:9050",
                url,
            ],
            capture_output=True,
            timeout=45,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout
        last_err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
        time.sleep(5)
    raise RuntimeError(f"failed to fetch {url} via reader Tor within {timeout_s}s: {last_err}")


def main() -> None:
    with scenario("s7_address_move") as data:
        try:
            # 1. Verify move_address.py WITHOUT --confirmed refuses with exit code 2.
            refuse_proc = subprocess.run(
                [sys.executable, str(RUNBOOKS_DIR / "move_address.py")],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            data["refusal_without_confirmed"] = {
                "rc": refuse_proc.returncode,
                "stdout": refuse_proc.stdout.strip(),
                "stderr": refuse_proc.stderr.strip(),
            }
            assert refuse_proc.returncode == 2, (
                f"expected move_address.py without --confirmed to exit 2, got {refuse_proc.returncode}: "
                f"stdout={refuse_proc.stdout.strip()!r} stderr={refuse_proc.stderr.strip()!r}"
            )

            # 2. Capture old master address and key bytes before moving.
            old_master = master_addr()
            old_master_key_bytes = dexec(
                "op-vault", ["python3", "/opt/op/vault.py", "export", "master"], timeout=30
            )
            assert old_master_key_bytes, "op-vault exported empty master key"
            data["old_master"] = old_master

            # 3. Execute move_address.py --confirmed.
            move_out = sh(
                sys.executable,
                str(RUNBOOKS_DIR / "move_address.py"),
                "--confirmed",
                timeout=600,
            ).decode("utf-8", errors="replace")
            move_lines = [ln.strip() for ln in move_out.splitlines() if ln.strip()]
            assert move_lines, "move_address.py --confirmed produced empty output"
            move_info: dict[str, Any] = json.loads(move_lines[-1])

            new_master = str(move_info["new_master"]).strip().lower()
            new_backup = str(move_info["new_backup"]).strip().lower()
            version = int(move_info["version"])
            data["move_summary"] = move_info

            assert move_info.get("old_master") == old_master, (
                f"move_address old_master mismatch: {move_info.get('old_master')!r} != {old_master!r}"
            )
            assert new_master != old_master, "new_master must differ from old_master"
            assert new_backup not in (old_master, new_master), "new_backup must be distinct"
            assert move_info.get("balancer") == "balancer-b", f"unexpected balancer: {move_info!r}"

            # 4. Wait for next activation slot and confirm all 4 fronts activate version N+1
            #    and contribute intro points to the new master descriptor.
            wait_next_slot()

            def _all_fronts_activated() -> bool:
                for front in FRONTS:
                    try:
                        st = front_status(front)
                    except Exception:
                        return False
                    if int(st.get("bundle_version", -1)) != version:
                        return False
                return True

            assert wait_until(_all_fronts_activated, timeout_s=120, interval_s=5), (
                f"not all fronts activated bundle_version={version} after wait_next_slot()"
            )

            pre_hijack_by_front: dict[str, int] = {}
            pre_hijack_total = 0

            def _new_master_ready() -> bool:
                nonlocal pre_hijack_by_front, pre_hijack_total
                ok, by_front, total = _check_all_fronts_in_master(new_master)
                pre_hijack_by_front = by_front
                pre_hijack_total = total
                return ok

            assert wait_until(_new_master_ready, timeout_s=180, interval_s=10), (
                f"new master {new_master} did not include intro points from all 4 fronts: "
                f"by_front={pre_hijack_by_front!r} total={pre_hijack_total}"
            )
            data["pre_hijack_intro_points_by_front"] = pre_hijack_by_front
            data["pre_hijack_intro_points_total"] = pre_hijack_total

            # 5. Fetch /address.txt.asc through NEW master and verify against reader's identity.gpg.
            _reader_newnym()
            time.sleep(2)
            new_asc = fetch_past_captcha(new_master, "/address.txt.asc", via="reader")
            rc, out, err = _verify_statement_in_reader(new_asc)
            assert rc == 0, f"verify_statement failed on new_master statement (rc={rc}): {err or out}"
            verified_stmt = json.loads(out)
            data["verified_statement"] = verified_stmt

            assert verified_stmt.get("current") == new_master, (
                f"statement current {verified_stmt.get('current')!r} != new_master {new_master!r}"
            )
            assert verified_stmt.get("supersedes") == old_master, (
                f"statement supersedes {verified_stmt.get('supersedes')!r} != old_master {old_master!r}"
            )
            assert verified_stmt.get("backup") == new_backup, (
                f"statement backup {verified_stmt.get('backup')!r} != new_backup {new_backup!r}"
            )

            # 6. Hijack test: stop old balancer, forge statement with fresh attacker key,
            #    run rogue in master-hijack mode on old_master, fetch via old_master,
            #    and confirm verify_statement raises StatementError.
            compose("stop", "balancer", timeout=60)

            forged_asc = sh(
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "poc-base",
                "python3",
                "-c",
                _MAKE_FORGED_STATEMENT_SCRIPT,
                old_master,
                new_master,
                timeout=90,
            )
            assert b"-----BEGIN PGP SIGNED MESSAGE-----" in forged_asc, (
                "forged statement generator did not produce a clear-signed PGP message"
            )

            _stop_rogue()
            env = os.environ.copy()
            env["ROGUE_MODE"] = "master-hijack"
            compose("up", "-d", "rogue", profiles=("rogue",), env=env, timeout=120)

            def _rogue_exec_ready() -> bool:
                try:
                    dexec("rogue", ["mkdir", "-p", "/run/ob", "/srv/forged"], timeout=15)
                    return True
                except subprocess.SubprocessError:
                    return False

            assert wait_until(_rogue_exec_ready, timeout_s=45, interval_s=2), (
                "rogue container did not become ready for exec"
            )

            # Pipe master key and forged statement atomically into rogue.
            dexec(
                "rogue",
                [
                    "sh",
                    "-c",
                    "umask 077; cat > /run/ob/.master.key.tmp && mv /run/ob/.master.key.tmp /run/ob/master.key",
                ],
                input=old_master_key_bytes,
                timeout=20,
            )
            dexec(
                "rogue",
                [
                    "sh",
                    "-c",
                    "cat > /srv/forged/.address.txt.asc.tmp "
                    "&& chmod 0644 /srv/forged/.address.txt.asc.tmp "
                    "&& mv /srv/forged/.address.txt.asc.tmp /srv/forged/address.txt.asc",
                ],
                input=forged_asc,
                timeout=20,
            )

            rogue_pts: set[str] = set()
            rogue_instance = ""

            def _rogue_ready() -> bool:
                nonlocal rogue_pts, rogue_instance
                try:
                    raw = dexec("rogue", ["python3", "-c", _ROGUE_HIJACK_READY_SCRIPT], timeout=20)
                    info = json.loads(raw.decode("utf-8").strip())
                except Exception:
                    return False
                if info.get("ready") and info.get("intro_points"):
                    rogue_pts = {str(p) for p in info["intro_points"] if p}
                    rogue_instance = str(info.get("instance", ""))
                    return True
                return False

            if not wait_until(_rogue_ready, timeout_s=150, interval_s=4):
                rlog = dexec("rogue", ["cat", "/run/onion/rogue.log"], check=False, timeout=15).decode(
                    "utf-8", errors="replace"
                )
                raise RuntimeError(f"rogue master-hijack did not bootstrap within 150s; rogue.log:\n{rlog}")

            def _old_master_points_to_rogue() -> bool:
                try:
                    pub = fetch_intro_points(old_master, via="reader", retries=1, timeout_s=25.0)
                except Exception:
                    return False
                return bool(pub & rogue_pts)

            if not wait_until(_old_master_points_to_rogue, timeout_s=180, interval_s=8):
                ob_log = dexec("rogue", ["tail", "-n", "40", "/run/ob/onionbalance.log"], check=False, timeout=15).decode(
                    "utf-8", errors="replace"
                )
                raise RuntimeError(
                    f"rogue did not publish hijacked descriptor for old_master {old_master} within 180s; "
                    f"onionbalance.log:\n{ob_log}"
                )

            fetched_forged = _fetch_plain_over_reader_tor(old_master, "/address.txt.asc", timeout_s=120.0)
            assert b"-----BEGIN PGP SIGNED MESSAGE-----" in fetched_forged, (
                f"unexpected response from hijacked old_master: {fetched_forged[:200]!r}"
            )
            assert new_master.encode("ascii") not in fetched_forged, (
                "fetched forged statement unexpectedly contained new_master"
            )

            forged_rc, forged_out, forged_err = _verify_statement_in_reader(fetched_forged)
            data["hijack_test"] = {
                "rogue_instance": rogue_instance,
                "fetched_bytes": len(fetched_forged),
                "verify_rc": forged_rc,
                "verify_stdout": forged_out,
                "verify_stderr": forged_err,
            }
            assert forged_rc != 0, (
                f"verify_statement MUST reject forged statement from hijacked old_master, "
                f"but succeeded: {forged_out!r}"
            )

            # 7. Confirm new_master descriptor still includes >= 1 intro point from ALL 4 fronts.
            final_by_front: dict[str, int] = {}
            final_total = 0

            def _final_new_master_ok() -> bool:
                nonlocal final_by_front, final_total
                ok, by_front, total = _check_all_fronts_in_master(new_master)
                final_by_front = by_front
                final_total = total
                return ok

            assert wait_until(_final_new_master_ok, timeout_s=90, interval_s=5), (
                f"final check failed: new_master {new_master} missing fronts: "
                f"by_front={final_by_front!r} total={final_total}"
            )
            data["new_master_intro_points_by_front"] = final_by_front
            data["new_master_intro_points_total"] = final_total
        finally:
            _stop_rogue()


if __name__ == "__main__":
    main()
