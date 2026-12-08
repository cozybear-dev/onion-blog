"""Shared host-side scenario harness (stdlib + stdlib-only pocblog modules)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

SCENARIOS_DIR = Path(__file__).resolve().parent
POC_DIR = SCENARIOS_DIR.parent
REPO_ROOT = POC_DIR.parent
LIB_DIR = POC_DIR / "lib"
RUNBOOKS_DIR = POC_DIR / "runbooks"
RESULTS_DIR = POC_DIR / "results"
FLOOD_SCRIPT = POC_DIR / "flood" / "flood.py"

for _p in (str(LIB_DIR), str(RUNBOOKS_DIR), str(SCENARIOS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common import (  # noqa: E402
    ALL_MACHINES,
    COMPOSE_FILE,
    FRONTS,
    compose,
    dexec,
    op_ssh,
    pipe,
    sh,
    wait_until,
)
from pocblog.stats import Summary  # noqa: E402
from pocblog.thresholds import REACH_TIMEOUT_S, SLOT_SECONDS_POC  # noqa: E402

__all__ = [
    "ALL_MACHINES",
    "COMPOSE_FILE",
    "FRONTS",
    "POC_DIR",
    "REPO_ROOT",
    "RESULTS_DIR",
    "RUNBOOKS_DIR",
    "SCENARIOS_DIR",
    "Summary",
    "compose",
    "dexec",
    "dropped",
    "fetch_intro_points",
    "front_addrs",
    "front_own_intro_points",
    "front_status",
    "master_addr",
    "master_intro_points",
    "measure",
    "op_ssh",
    "pipe",
    "run_scenario",
    "scenario",
    "sh",
    "start_flood",
    "stop_flood",
    "utc_now_iso",
    "wait_next_slot",
    "wait_until",
]

_FETCH_INTRO_KEYS_SCRIPT = r"""
import json
import queue
import sys
import time
from stem.control import Controller, EventType
from pocblog.descriptors import intro_auth_keys

addr = sys.argv[1].strip().lower()
control_port = int(sys.argv[2])
timeout_s = float(sys.argv[3])
addr_no_suffix = addr[:-6] if addr.endswith(".onion") else addr

q = queue.Queue()

def on_content(ev):
    ev_addr = (getattr(ev, "address", None) or "").strip().lower()
    if ev_addr != addr_no_suffix:
        return
    desc = getattr(ev, "descriptor", None)
    if desc is not None:
        text = str(desc).strip()
        if len(text) >= 5:
            q.put(text)
            return
    lines = str(ev).splitlines()
    if len(lines) >= 2:
        body = lines[1:]
        if body and body[-1].strip() in (".", "OK"):
            body = body[:-1]
        text = "\n".join(body).strip()
        if len(text) >= 5:
            q.put(text)

with Controller.from_port(address="127.0.0.1", port=control_port) as ctrl:
    ctrl.authenticate()
    ctrl.add_event_listener(on_content, EventType.HS_DESC_CONTENT)
    try:
        resp = ctrl.msg(f"HSFETCH {addr_no_suffix}")
        if not resp.is_ok():
            print(f"HSFETCH failed: {resp}", file=sys.stderr)
            sys.exit(2)
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                print(f"timed out waiting for HS_DESC_CONTENT for {addr}", file=sys.stderr)
                sys.exit(3)
            try:
                body = q.get(timeout=rem)
            except queue.Empty:
                print(f"timed out waiting for HS_DESC_CONTENT for {addr}", file=sys.stderr)
                sys.exit(3)
            try:
                keys = sorted(intro_auth_keys(body, addr))
            except Exception:
                continue
            if keys:
                print(json.dumps(keys))
                sys.exit(0)
    finally:
        try:
            ctrl.remove_event_listener(on_content)
        except Exception:
            pass
"""

_FRONT_OWN_INTRO_KEYS_SCRIPT = r"""
import json
from pathlib import Path
from stem.control import Controller
from pocblog.descriptors import intro_auth_keys

addr = Path("/run/onion/instance/hostname").read_text(encoding="utf-8").strip().lower()
addr_no_suffix = addr[:-6] if addr.endswith(".onion") else addr
with Controller.from_port(address="127.0.0.1", port=9051) as ctrl:
    ctrl.authenticate()
    desc = ctrl.get_info(f"hs/service/desc/id/{addr_no_suffix}")
keys = sorted(intro_auth_keys(desc, addr))
print(json.dumps(keys))
"""


def utc_now_iso() -> str:
    """Return current UTC time in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_onion(addr: str) -> str:
    clean = addr.strip().lower()
    if clean.startswith("http://"):
        clean = clean[len("http://") :]
    elif clean.startswith("https://"):
        clean = clean[len("https://") :]
    clean = clean.split("/", 1)[0]
    if clean and not clean.endswith(".onion"):
        clean = f"{clean}.onion"
    return clean


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


class _ScenarioContext:
    """Context manager that runs a scenario, records results JSON, and reports PASS/FAIL."""

    def __init__(self, name: str, *, exit_on_finish: bool = True) -> None:
        self.name = name
        self.exit_on_finish = exit_on_finish
        self.data: dict[str, Any] = {}
        self.started: str = ""
        self.finished: str = ""
        self.passed: bool = False
        self.error: str | None = None

    def __enter__(self) -> dict[str, Any]:
        self.started = utc_now_iso()
        return self.data

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> bool:
        self.finished = utc_now_iso()
        interrupted = exc_type is KeyboardInterrupt

        if exc_type is None:
            self.passed = True
            self.error = None
        elif exc_type is SystemExit:
            code = exc.code if isinstance(exc, SystemExit) else 1
            if code in (0, None):
                self.passed = True
                self.error = None
            else:
                self.passed = False
                self.error = f"SystemExit({code})"
        else:
            self.passed = False
            msg = str(exc).strip() if exc is not None else ""
            if exc_type is AssertionError and msg:
                self.error = msg
            elif msg:
                self.error = f"{exc_type.__name__}: {msg}"
            else:
                self.error = exc_type.__name__

        payload = {
            "name": self.name,
            "passed": self.passed,
            "error": self.error,
            "data": self.data,
            "started": self.started,
            "finished": self.finished,
        }
        _atomic_write_json(RESULTS_DIR / f"{self.name}.json", payload)

        if self.passed:
            print(f"PASS {self.name}", flush=True)
        else:
            print(f"FAIL {self.name}: {self.error}", flush=True)

        if interrupted:
            return False

        if self.exit_on_finish:
            raise SystemExit(0 if self.passed else 1)

        return True


def scenario(name: str, *, exit_on_finish: bool = True) -> _ScenarioContext:
    """Context manager yielding a mutable ``data`` dict for a scenario run.

    Writes ``poc/results/<name>.json``, prints ``PASS <name>`` or
    ``FAIL <name>: <reason>``, and by default exits the process with 0 or 1.
    """
    return _ScenarioContext(name, exit_on_finish=exit_on_finish)


def run_scenario(name: str, fn: Callable[[dict[str, Any]], None]) -> int:
    """Run ``fn(data)`` inside :func:`scenario` and return exit code 0 or 1."""
    ctx = _ScenarioContext(name, exit_on_finish=False)
    with ctx as data:
        fn(data)
    return 0 if ctx.passed else 1


def measure(
    target: str,
    attempts: int = 50,
    concurrency: int = 5,
    path: str = "/",
    timeout: int = REACH_TIMEOUT_S,
    newnym_every: int = 10,
) -> Summary:
    """Run ``reader``'s ``measure.py`` against *target* and return a :class:`Summary`."""
    clean_target = _normalize_onion(target)
    req_path = path if path.startswith("/") else f"/{path}"
    batches = max(1, math.ceil(max(1, attempts) / max(1, concurrency)))
    cmd_timeout = max(120, int(batches * timeout + 120))
    out = dexec(
        "reader",
        [
            "python3",
            "/opt/reader/measure.py",
            "--target",
            clean_target,
            "--path",
            req_path,
            "--attempts",
            str(attempts),
            "--concurrency",
            str(concurrency),
            "--timeout",
            str(timeout),
            "--newnym-every",
            str(newnym_every),
        ],
        timeout=cmd_timeout,
    )
    lines = [line.strip() for line in out.decode("utf-8").splitlines() if line.strip()]
    if not lines:
        raise RuntimeError("reader measure.py produced empty output")
    return Summary.from_dict(json.loads(lines[-1]))


def front_status(front: str) -> dict[str, Any]:
    """Read ``http://127.0.0.1:8081/status`` JSON inside *front*."""
    out = dexec(
        front,
        ["curl", "-sS", "--fail", "--max-time", "10", "http://127.0.0.1:8081/status"],
        timeout=20,
    )
    data = json.loads(out.decode("utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError(f"unexpected /status payload from {front}: {data!r}")
    return data


def front_addrs() -> dict[str, str]:
    """Return ``{front: '<addr>.onion'}`` for every currently running front."""
    addrs: dict[str, str] = {}
    for front in FRONTS:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "exec",
                "-T",
                front,
                "cat",
                "/run/onion/instance/hostname",
            ],
            capture_output=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            continue
        addr = _normalize_onion(proc.stdout.decode("utf-8", errors="replace"))
        if addr:
            addrs[front] = addr
    return addrs


def master_addr() -> str:
    """Return the live master .onion address.

    Prefers ``/var/lib/poc/master_address`` on a running front so address moves
    (Scenario 7) are reflected immediately; falls back to ``op-vault status``.
    """
    for front in FRONTS:
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "exec",
                "-T",
                front,
                "cat",
                "/var/lib/poc/master_address",
            ],
            capture_output=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            addr = _normalize_onion(proc.stdout.decode("utf-8", errors="replace"))
            if addr.endswith(".onion") and len(addr) == 62:
                return addr

    vault_out = dexec("op-vault", ["python3", "/opt/op/vault.py", "status"], timeout=30)
    vault_data = json.loads(vault_out.decode("utf-8"))
    addr = _normalize_onion(str(vault_data.get("master", "")))
    if not addr:
        raise RuntimeError("could not determine master .onion address from fronts or op-vault")
    return addr


def fetch_intro_points(
    onion_addr: str,
    via: str = "reader",
    control_port: int | None = None,
    timeout_s: float = 45.0,
    retries: int = 3,
) -> set[str]:
    """Fetch and decrypt a v3 descriptor via *via*'s Tor ControlPort and return intro auth keys."""
    addr = _normalize_onion(onion_addr)
    port = control_port if control_port is not None else (9059 if via == "reader" else 9051)
    last_err = "unknown error"

    for attempt in range(1, max(1, retries) + 1):
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "exec",
                "-T",
                via,
                "python3",
                "-c",
                _FETCH_INTRO_KEYS_SCRIPT,
                addr,
                str(port),
                str(timeout_s),
            ],
            capture_output=True,
            timeout=timeout_s + 20.0,
            check=False,
        )
        if proc.returncode == 0:
            try:
                keys = json.loads(proc.stdout.decode("utf-8"))
            except json.JSONDecodeError as exc:
                last_err = f"invalid JSON from intro fetch helper: {exc}"
            else:
                if isinstance(keys, list) and keys:
                    return {str(k) for k in keys}
                last_err = "empty intro point list"
        else:
            last_err = (
                proc.stderr.decode("utf-8", errors="replace").strip()
                or proc.stdout.decode("utf-8", errors="replace").strip()
                or f"exit code {proc.returncode}"
            )
        if attempt < retries:
            time.sleep(5)

    raise RuntimeError(
        f"fetch_intro_points({addr!r}, via={via!r}, port={port}) failed after {retries} attempts: {last_err}"
    )


def master_intro_points(
    addr: str | None = None,
    *,
    via: str = "reader",
    control_port: int | None = None,
    timeout_s: float = 45.0,
    retries: int = 3,
) -> set[str]:
    """Return the set of base64 ed25519 intro auth keys published in the master descriptor."""
    target = addr if addr is not None else master_addr()
    return fetch_intro_points(
        target,
        via=via,
        control_port=control_port,
        timeout_s=timeout_s,
        retries=retries,
    )


def front_own_intro_points(front: str) -> set[str]:
    """Return the set of base64 ed25519 intro auth keys currently reported by *front*."""
    try:
        status = front_status(front)
        pts = status.get("own_intro_points")
        if isinstance(pts, list) and pts:
            return {str(p) for p in pts if p}
    except Exception:
        pass

    out = dexec(front, ["python3", "-c", _FRONT_OWN_INTRO_KEYS_SCRIPT], timeout=30)
    keys = json.loads(out.decode("utf-8"))
    if not isinstance(keys, list):
        raise RuntimeError(f"unexpected intro keys output from {front}: {keys!r}")
    return {str(k) for k in keys if k}


def dropped(balancer: str = "balancer") -> list[dict[str, Any]]:
    """Read and parse ``<balancer>:/var/lib/poc/dropped.json`` (returns ``[]`` if missing)."""
    out = dexec(
        balancer,
        [
            "sh",
            "-c",
            "if [ -f /var/lib/poc/dropped.json ]; then cat /var/lib/poc/dropped.json; else echo '[]'; fi",
        ],
        timeout=15,
    )
    raw = out.decode("utf-8").strip()
    if not raw:
        return []
    parsed = json.loads(raw)
    if not isinstance(parsed, list):
        raise RuntimeError(f"expected JSON list in {balancer}:/var/lib/poc/dropped.json, got {type(parsed).__name__}")
    return parsed


def wait_next_slot(slot_seconds: int = SLOT_SECONDS_POC, buffer_s: int = 30) -> float:
    """Sleep until the next ``slot_seconds`` epoch boundary plus ``buffer_s`` seconds."""
    if slot_seconds <= 0:
        raise ValueError(f"slot_seconds must be positive, got {slot_seconds!r}")
    now = time.time()
    next_boundary = (math.floor(now / slot_seconds) + 1) * slot_seconds
    wake_at = next_boundary + max(0, buffer_s)
    remaining = wake_at - time.time()
    if remaining > 0:
        time.sleep(remaining)
    return wake_at


def start_flood(
    mode: str,
    targets: str | Sequence[str],
    rate: float,
    duration: int | None = None,
) -> subprocess.Popen[str]:
    """Start the flood generator container (raises if ``poc/flood/flood.py`` is absent)."""
    if not FLOOD_SCRIPT.is_file():
        raise RuntimeError("poc/flood/flood.py is not installed")
    target_arg = targets if isinstance(targets, str) else ",".join(targets)
    cmd = [
        "docker",
        "compose",
        "-f",
        str(COMPOSE_FILE),
        "--profile",
        "flood",
        "run",
        "--rm",
        "flood",
        "python3",
        "/opt/flood/flood.py",
        "--mode",
        mode,
        "--target",
        target_arg,
        "--rate",
        str(rate),
    ]
    if duration is not None:
        cmd.extend(["--duration", str(duration)])
    return subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def stop_flood(proc: subprocess.Popen[str]) -> list[dict[str, Any]]:
    """Stop a running flood process and parse its JSON-lines stdout."""
    if not FLOOD_SCRIPT.is_file():
        raise RuntimeError("poc/flood/flood.py is not installed")
    if proc.poll() is None:
        proc.terminate()
        try:
            stdout, _ = proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, _ = proc.communicate(timeout=10)
    else:
        stdout, _ = proc.communicate(timeout=10)

    records: list[dict[str, Any]] = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records
