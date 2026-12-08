"""Mode-agnostic fleet lifecycle & Day-2 maintenance operations.

Runs identically on the local PoC cluster (`PoCTransport`) and on production
Qubes/Tails workstations (`ProdTransport`), automating:
- Fleet health dashboard (`status`)
- Auto-versioned publishing (`publish`, `new-post`)
- VPS enrollment & public-material handoff (`enroll`)
- Front registration & one-command replacement/rekey (`register-fronts`, `replace-front`)
- Fail-closed planned balancer reboot (`reboot-balancer`)
- Weekly cryptographic integrity & cross-front consistency probe (`verify`)
- Weekly rolling OS security upgrades (`upgrade`)
- Monthly rotating drills 1–4 (`drill`)
- Auto-calibrated balancer watchdog (`watch`)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from onionops.transport import POC_DIR, Transport, run_cmd, wait_until

# Ensure poc/lib is importable for stdlib-only pocblog helpers (obconfig, clientauth, statement).
_POC_LIB = POC_DIR / "lib"
if str(_POC_LIB) not in sys.path:
    sys.path.insert(0, str(_POC_LIB))

from pocblog.obconfig import render_ob_config  # noqa: E402
from pocblog.statement import parse_statement  # noqa: E402

_V3_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")
_SAFE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_CLIENT_AUTH_RE = re.compile(r"^descriptor:x25519:[A-Z2-7]{52}$")
PLANNED_REBOOT_WINDOW_S = 600


_ADMIN_FETCH_MASTER_DESC_SCRIPT = r"""
import json, os, queue, re, sys, time
from stem.control import Controller, EventType
from pocblog.descriptors import intro_auth_keys

addr = sys.argv[1].strip().lower()
timeout_s = float(sys.argv[2])
addr_no_suffix = addr[:-6] if addr.endswith(".onion") else addr
host = os.environ.get("ONIONBLOG_TOR_CONTROL_HOST", "127.0.0.1")
port = int(os.environ.get("ONIONBLOG_TOR_CONTROL_PORT", "9051"))
rev_re = re.compile(r"^revision-counter\s+(\d+)\s*$", re.MULTILINE)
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

with Controller.from_port(address=host, port=port) as ctrl:
    ctrl.authenticate()
    ctrl.add_event_listener(on_content, EventType.HS_DESC_CONTENT)
    try:
        resp = ctrl.msg(f"HSFETCH {addr_no_suffix}")
        if not resp.is_ok():
            print(json.dumps({"ok": False, "error": f"HSFETCH failed: {resp}"}))
            sys.exit(0)
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                print(json.dumps({"ok": False, "error": "timeout"}))
                sys.exit(0)
            try:
                body = q.get(timeout=rem)
            except queue.Empty:
                print(json.dumps({"ok": False, "error": "timeout"}))
                sys.exit(0)
            m = rev_re.search(body)
            keys = sorted(intro_auth_keys(body, addr))
            print(json.dumps({
                "ok": True,
                "revision_counter": int(m.group(1)) if m else None,
                "intro_keys": keys,
                "intro_count": len(keys),
            }))
            sys.exit(0)
    finally:
        try:
            ctrl.remove_event_listener(on_content)
        except Exception:
            pass
"""

def _read_state_str(t: Transport, name: str) -> str | None:
    raw = t.read_admin_file(f"state/{name}")
    return raw.decode("utf-8", errors="replace").strip() if raw is not None else None


def front_quorum(total_fronts: int) -> int:
    """Strict majority quorum for >=3 fronts (e.g. 3/4, 2/3), or >=1 for <=2 fronts (C11-L1 / C12-I2)."""
    return (total_fronts // 2) + 1 if total_fronts >= 3 else 1


def latch_compromised(t: Transport) -> dict[str, Any]:
    """Manually latch `state/balancer_status = compromised`, halting all balancer operations (C12-L3)."""
    t.write_admin_file("state/balancer_status", b"compromised\n", mode=0o644)
    t.delete_admin_file("state/planned_reboot")
    if t.read_admin_file("state/move_state.json") is None:
        t.delete_admin_file("state/move_target")
    return {
        "balancer_status": "compromised",
        "active_balancer": t.active_balancer(),
        "move_in_progress": t.read_admin_file("state/move_state.json") is not None,
    }


def _normalize_hk_short(hk: str) -> str:
    parts = hk.strip().split()
    return f"{parts[0]} {parts[1]}" if len(parts) >= 2 else hk.strip()


def load_burned_nodes(t: Transport) -> list[dict[str, str]]:
    """Load permanently burned (seized/retired) node records from `state/burned_nodes.json` (C10-M1 / C11-I1)."""
    raw = t.read_admin_file("state/burned_nodes.json")
    if raw is None:
        return []
    if not raw.strip():
        raise RuntimeError("REFUSED: state/burned_nodes.json exists but is empty/truncated")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"REFUSED: corrupt state/burned_nodes.json: {exc}") from exc
    if not isinstance(parsed, list) or not all(isinstance(x, dict) for x in parsed):
        raise RuntimeError("REFUSED: state/burned_nodes.json must be a JSON list of objects")
    return parsed


def _node_burned_kwargs(t: Transport, target_name: str) -> tuple[str, str]:
    """Look up (admin_onion, ssh_host_key) for *target_name* from inventory.json & ssh/known_hosts (C11-I2)."""
    onion = ""
    hk = ""
    inv_raw = t.read_admin_file("inventory.json")
    if inv_raw:
        try:
            inv = json.loads(inv_raw.decode("utf-8"))
            if isinstance(inv, dict) and isinstance(inv.get(target_name), dict):
                onion = str(inv[target_name].get("admin_onion", "")).strip().lower()
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
    if onion:
        kh_raw = t.read_admin_file("ssh/known_hosts")
        if kh_raw:
            for ln in kh_raw.decode("utf-8", errors="replace").splitlines():
                parts = ln.strip().split()
                if len(parts) >= 3 and parts[0].lower() == onion:
                    hk = f"{parts[1]} {parts[2]}"
                    break
    return onion, hk


def assert_is_balancer(t: Transport, target_name: str, *, require_enrolled: bool = False) -> None:
    """Refuse targeting a front (or non-balancer) with balancer-only operations (C11-L2)."""
    tname = str(target_name).strip()
    if not tname:
        raise PermissionError("REFUSED: empty balancer target name")
    if hasattr(t, "fronts"):
        try:
            if tname in set(t.fronts()):
                raise PermissionError(
                    f"REFUSED: target {tname!r} is a front, not a balancer; refusing balancer operation."
                )
        except PermissionError:
            raise
        except Exception:
            pass
    inv_raw = t.read_admin_file("inventory.json")
    inv: dict[str, Any] = {}
    if inv_raw:
        try:
            parsed = json.loads(inv_raw.decode("utf-8"))
            if isinstance(parsed, dict):
                inv = parsed
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
    meta = inv.get(tname)
    if isinstance(meta, dict):
        role = str(meta.get("role", "")).strip().lower()
        if role == "front" or "health_onion" in meta:
            raise PermissionError(
                f"REFUSED: target {tname!r} has role 'front' in inventory.json, not 'balancer'."
            )
        if role and role != "balancer":
            raise PermissionError(
                f"REFUSED: target {tname!r} has unexpected role {role!r} in inventory.json, expected 'balancer'."
            )
    elif require_enrolled:
        raise PermissionError(
            f"REFUSED: target balancer {tname!r} is not enrolled in inventory.json."
        )


def burn_node(
    t: Transport,
    name: str,
    *,
    admin_onion: str = "",
    ssh_host_key: str = "",
    reason: str = "balancer_move_compromised",
) -> dict[str, str]:
    """Permanently record *name* / *admin_onion* / *ssh_host_key* in `state/burned_nodes.json` (C10-M1)."""
    burned = load_burned_nodes(t)
    entry = {
        "name": str(name).strip(),
        "admin_onion": str(admin_onion).strip().lower(),
        "ssh_host_key": _normalize_hk_short(ssh_host_key) if ssh_host_key else "",
        "reason": reason,
        "burned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT00:00:00Z"),
    }
    for existing in burned:
        if (
            existing.get("name") == entry["name"]
            and existing.get("admin_onion") == entry["admin_onion"]
            and existing.get("ssh_host_key") == entry["ssh_host_key"]
        ):
            return existing
    burned.append(entry)
    t.write_admin_file(
        "state/burned_nodes.json",
        (json.dumps(burned, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        mode=0o600,
    )
    return entry


def assert_not_burned(
    t: Transport,
    target_name: str,
    *,
    admin_onion: str = "",
    ssh_host_key: str = "",
) -> None:
    """Refuse any operation referencing a permanently burned node name, admin_onion, or SSH host key (C10-M1)."""
    burned = load_burned_nodes(t)
    tname = str(target_name).strip()
    tonion = str(admin_onion).strip().lower()
    thk = _normalize_hk_short(ssh_host_key) if ssh_host_key else ""
    for rec in burned:
        if tname and rec.get("name") == tname:
            raise PermissionError(
                f"REFUSED: node {tname!r} is permanently burned in state/burned_nodes.json "
                f"(reason={rec.get('reason')!r}). Never reuse or push keys to a seized node."
            )
        if tonion and rec.get("admin_onion") and rec.get("admin_onion") == tonion:
            raise PermissionError(
                f"REFUSED: admin_onion {tonion!r} belongs to burned node {rec.get('name')!r}. "
                "Never re-enroll or push keys to a seized node."
            )
        if thk and rec.get("ssh_host_key") and rec.get("ssh_host_key") == thk:
            raise PermissionError(
                f"REFUSED: ssh_host_key matches burned node {rec.get('name')!r}. "
                "Never re-enroll or push keys to a seized node."
            )


def assert_balancer_not_latched(t: Transport, target_balancer: str) -> None:
    """Refuse ANY balancer operation on a non-balancer (C11-L2), a burned node (C10-M1 / C11-I2),
    or while `state/balancer_status == compromised` (M-3 / C11-M1), except toward the explicit new
    replacement balancer recorded in `state/move_target` (which must NEVER equal `active_balancer`).
    """
    assert_is_balancer(t, target_balancer)
    onion, hk = _node_burned_kwargs(t, target_balancer)
    assert_not_burned(t, target_balancer, admin_onion=onion, ssh_host_key=hk)
    status_flag = (_read_state_str(t, "balancer_status") or "").lower()
    if status_flag != "compromised":
        return
    move_target = (_read_state_str(t, "move_target") or "").strip()
    active_bal = ""
    if hasattr(t, "active_balancer"):
        active_bal = str(t.active_balancer() or "").strip()
    else:
        inv_raw = t.read_admin_file("inventory.json")
        if inv_raw:
            try:
                inv_obj = json.loads(inv_raw.decode("utf-8"))
                if isinstance(inv_obj, dict):
                    active_bal = str(inv_obj.get("active_balancer", "")).strip()
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
    if move_target and target_balancer == move_target and move_target != active_bal:
        return
    raise PermissionError(
        f"REFUSED: balancer is latched `compromised` (target={target_balancer!r}, "
        f"active_balancer={active_bal or 'unknown'}, active move_target={move_target or 'none'}). "
        "Do not send fresh keys or fronts to a seized balancer — complete `move-address --confirmed --target <new-balancer>`."
    )


def resolve_master_address(t: Transport) -> str:
    """Resolve the active master .onion strictly from admin inventory or offline vault (C8-M1 / C9-L5).

    Never trusts front-reported `get-master-address` values ahead of the vault/inventory, and
    never overwrites a corrupt/unparseable `inventory.json`.
    """
    inv_raw = t.read_admin_file("inventory.json")
    inv: dict[str, Any] | None = None
    inv_corrupt = False
    if inv_raw is not None:
        try:
            parsed = json.loads(inv_raw.decode("utf-8"))
            if isinstance(parsed, dict):
                inv = parsed
                if isinstance(inv.get("master_address"), str):
                    cand = inv["master_address"].strip().lower()
                    if _V3_ONION_RE.fullmatch(cand):
                        return cand
            else:
                inv_corrupt = True
        except (UnicodeDecodeError, json.JSONDecodeError):
            inv_corrupt = True

    st = t.vault_status()
    addr = str(st.get("master", "")).strip().lower()
    if not _V3_ONION_RE.fullmatch(addr):
        raise RuntimeError(f"could not determine valid master .onion address from vault (got {addr!r})")
    # C9-L5: pin vault-derived master address ONLY when inventory was absent or cleanly parsed as a dict.
    if not inv_corrupt:
        try:
            to_write = dict(inv) if inv is not None else {}
            to_write["master_address"] = addr
            t.write_admin_file("inventory.json", (json.dumps(to_write, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        except Exception:
            pass
    return addr


def fetch_master_descriptor(t: Transport, master_addr: str, timeout_s: float = 20.0) -> dict[str, Any]:
    """Fetch live master descriptor via admin Tor control port and parse revision + intro keys."""
    out = t.admin_python(
        _ADMIN_FETCH_MASTER_DESC_SCRIPT,
        master_addr,
        str(timeout_s),
        timeout=timeout_s + 15.0,
    ).decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if not lines:
        return {"ok": False, "error": "empty response"}
    return json.loads(lines[-1])


def fleet_status(t: Transport) -> dict[str, Any]:
    """Collect a comprehensive status snapshot across fronts, active balancer, and master descriptor."""
    balancer_name = t.active_balancer()
    bal_status_flag = _read_state_str(t, "balancer_status") or "unknown"
    planned_raw = _read_state_str(t, "planned_reboot")
    planned_age: float | None = None
    if planned_raw:
        try:
            planned_age = round(time.time() - float(planned_raw), 1)
        except ValueError:
            planned_age = None

    fronts_report: dict[str, Any] = {}
    front_intro_sets: dict[str, set[str]] = {}
    front_master_mismatches: dict[str, str] = {}

    # C8-M1: resolve trusted master_address from admin inventory / vault FIRST (never from fronts).
    try:
        master_addr = resolve_master_address(t)
    except Exception:
        master_addr = ""

    for front in t.fronts():
        try:
            raw = t.ssh(front, "status", timeout=30).decode("utf-8").strip()
            info = json.loads(raw)
            fronts_report[front] = info
            reported_m = str(info.get("master_address", "")).strip().lower()
            if master_addr and reported_m != master_addr:
                front_master_mismatches[front] = reported_m
            own = info.get("health", {}).get("own_intro_points", [])
            if isinstance(own, list):
                front_intro_sets[front] = {str(k) for k in own}
        except Exception as exc:
            fronts_report[front] = {"reachable": False, "error": str(exc)}

    try:
        bal_raw = t.ssh(balancer_name, "status", timeout=30).decode("utf-8").strip()
        balancer_report = json.loads(bal_raw)
    except Exception as exc:
        balancer_report = {"reachable": False, "error": str(exc)}

    balancer_report["name"] = balancer_name
    balancer_report["state_flag"] = bal_status_flag
    balancer_report["planned_reboot_age_s"] = planned_age
    # N3 visibility: extract each front's latest balancer->front health reachability from guard.log.
    guard_health: dict[str, str] = {}
    for ln in balancer_report.get("guard_log_tail", []):
        m_f = re.search(r"\bfront=([a-z0-9-]+)\b", str(ln))
        m_h = re.search(r"\bhealth=(ok|unreachable)\b", str(ln))
        if m_f and m_h:
            guard_health[m_f.group(1)] = m_h.group(1)
    balancer_report["guard_health"] = guard_health

    master_desc: dict[str, Any] = {"ok": False, "error": "master address unknown"}
    per_front_published: dict[str, int] = {}
    if master_addr:
        try:
            master_desc = fetch_master_descriptor(t, master_addr, timeout_s=20.0)
            if master_desc.get("ok"):
                pub_keys = set(master_desc.get("intro_keys", []))
                for fname, own_set in front_intro_sets.items():
                    matched = len(pub_keys & own_set)
                    if matched == 0:
                        # During Tor v3 overlap period, fall back to front's published instance descriptor.
                        inst_h = str(fronts_report.get(fname, {}).get("instance_hostname", "")).strip().lower()
                        if _V3_ONION_RE.fullmatch(inst_h):
                            inst_desc = fetch_master_descriptor(t, inst_h, timeout_s=15.0)
                            if inst_desc.get("ok"):
                                matched = len(pub_keys & set(inst_desc.get("intro_keys", [])))
                    per_front_published[fname] = matched
        except Exception as exc:
            master_desc = {"ok": False, "error": str(exc)}

    healthy_fronts = sum(
        1
        for f in fronts_report.values()
        if f.get("reachable") and f.get("health", {}).get("selfcheck") in {"ok", "unknown"}
    )
    all_versions = sorted(
        {
            int(f["health"]["bundle_version"])
            for f in fronts_report.values()
            if f.get("reachable") and isinstance(f.get("health", {}).get("bundle_version"), int)
        }
    )

    overall_ok = (
        bal_status_flag != "compromised"
        and balancer_report.get("reachable") is True
        and balancer_report.get("master_key_loaded") is True
        and len(balancer_report.get("dropped", [])) == 0
        and len(front_master_mismatches) == 0
        and healthy_fronts == len(t.fronts())
        and len(all_versions) == 1
        and master_desc.get("ok") is True
        and int(master_desc.get("intro_count", 0)) >= len(t.fronts())
    )

    return {
        "mode": t.mode_name,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "overall_ok": overall_ok,
        "master_address": master_addr,
        "front_master_mismatches": front_master_mismatches,
        "healthy_fronts": healthy_fronts,
        "total_fronts": len(t.fronts()),
        "bundle_versions": all_versions,
        "master_descriptor": {
            "ok": master_desc.get("ok", False),
            "revision_counter": master_desc.get("revision_counter"),
            "intro_count": master_desc.get("intro_count", 0),
            "per_front_published": per_front_published,
            "error": master_desc.get("error"),
        },
        "balancer": balancer_report,
        "fronts": fronts_report,
    }


def current_max_bundle_version(t: Transport) -> int:
    """Compute a manipulation-resistant baseline bundle version across local admin state & fronts (C8-M2).

    Uses local `state/last_published_version` plus the median of reachable fronts' active versions
    so a single compromised front reporting `bundle_version + 1000` cannot inflate the next version
    past `_MAX_VERSION_JUMP` on honest fronts, and repeated publishes within one 24h slot always
    advance monotonically.
    """
    local_last = 0
    raw_local = _read_state_str(t, "last_published_version")
    if raw_local and raw_local.isdigit():
        local_last = int(raw_local)

    versions: list[int] = []
    for front in t.fronts():
        try:
            raw = t.ssh(front, "status", timeout=20)
            st = json.loads(raw.decode("utf-8")).get("health", {})
            if isinstance(st, dict) and isinstance(st.get("bundle_version"), int) and st["bundle_version"] >= 0:
                versions.append(int(st["bundle_version"]))
        except Exception:
            continue

    honest_active = 0
    if versions:
        versions.sort()
        # C9-I3: lower median resists even 2 of 4 compromised fronts inflating bundle_version.
        honest_active = versions[(len(versions) - 1) // 2] if len(versions) >= 3 else versions[0]
    return max(local_last, honest_active)


def scaffold_new_post(t: Transport, title: str, *, slug: str | None = None, body: str | None = None) -> dict[str, Any]:
    """Create a metadata-clean UTC Markdown post inside the `build` compartment."""
    clean_slug = slug or re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    if not clean_slug or "/" in clean_slug or ".." in clean_slug:
        raise ValueError(f"invalid post slug: {clean_slug!r}")
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    post_body = body or "Write post content here. Avoid personal idioms, local times, or external links.\n"
    md = (
        f"---\n"
        f'title: "{title.replace(chr(34), chr(39))}"\n'
        f"date: {today_utc}T00:00:00Z\n"
        f"draft: false\n"
        f"---\n\n"
        f"{post_body.rstrip()}\n"
    )
    rel_path = f"content/posts/{clean_slug}.md"
    t.write_build_file(rel_path, md.encode("utf-8"))
    return {"path": rel_path, "title": title, "date_utc": f"{today_utc}T00:00:00Z"}


def publish_site(
    t: Transport,
    *,
    version: int | None = None,
    sde: int | None = None,
    verify_staged: bool = True,
    stage_timeout_s: float = 45.0,
    allow_partial: bool = False,
) -> dict[str, Any]:
    """Build (with leak check), sign, atomically SFTP-upload, and verify staging on all fronts (C8-M2).

    Auto-increments version from admin `state/last_published_version` and median active front
    version if *version* is None. Fails closed if any front rejects or fails to stage the bundle.
    """
    if version is None:
        current = current_max_bundle_version(t)
        version = max(1, current + 1)
    if version <= 0:
        raise ValueError(f"version must be > 0, got {version}")

    sde_ts = sde if sde is not None else (int(time.time()) // 86400) * 86400

    rc, public_tar, stderr_bytes = t.build_site_tar(sde_ts)
    if rc != 0:
        detail = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"build refused/failed (exit {rc}): {detail}")

    signed_tar = t.sign_bundle_tar(public_tar, version, sde_ts)

    # Extract bundle-N.tar and bundle-N.tar.sig in memory only and upload atomically to each front.
    import io
    import tarfile

    extracted: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(signed_tar), mode="r:") as tf:
        for member in tf.getmembers():
            if member.isreg():
                fobj = tf.extractfile(member)
                if fobj is not None:
                    extracted[Path(member.name).name] = fobj.read()

    tar_name = f"bundle-{version}.tar"
    sig_name = f"bundle-{version}.tar.sig"
    if tar_name not in extracted or sig_name not in extracted:
        raise RuntimeError(f"signed stream missing expected {tar_name}/{sig_name}; got {sorted(extracted)}")

    # C9-M1: compute expected SHA-256 of MANIFEST.json inside the signed bundle tar so we verify
    # exact content hash on every front (not just version number), and reserve version monotonically
    # BEFORE upload so a failed/partial publish never reuses the same version number.
    expected_manifest_sha256 = ""
    with tarfile.open(fileobj=io.BytesIO(extracted[tar_name]), mode="r:") as btf:
        for bm in btf.getmembers():
            if bm.isreg() and bm.name.lstrip("./") == "MANIFEST.json":
                mf = btf.extractfile(bm)
                if mf is not None:
                    expected_manifest_sha256 = hashlib.sha256(mf.read()).hexdigest()
                break
    if not expected_manifest_sha256:
        raise RuntimeError(f"signed bundle {tar_name} is missing MANIFEST.json")

    # C10-L3: never regress state/last_published_version when an explicit lower --version is passed.
    prev_local_raw = _read_state_str(t, "last_published_version")
    prev_local = int(prev_local_raw) if (prev_local_raw and prev_local_raw.isdigit()) else 0
    t.write_admin_file("state/last_published_version", f"{max(prev_local, version)}\n".encode("utf-8"))

    batch = (
        f"put __STAGE__/{sig_name} upload/{sig_name}.part\n"
        f"rename upload/{sig_name}.part upload/{sig_name}\n"
        f"put __STAGE__/{tar_name} upload/{tar_name}.part\n"
        f"rename upload/{tar_name}.part upload/{tar_name}\n"
    )
    # C9-L6: upload to ALL fronts collecting errors instead of aborting on the first unreachable front.
    uploaded: list[str] = []
    upload_errors: dict[str, str] = {}
    for front in t.fronts():
        try:
            t.sftp_batch(front, "inbox", {tar_name: extracted[tar_name], sig_name: extracted[sig_name]}, batch)
            uploaded.append(front)
        except Exception as exc:
            upload_errors[front] = str(exc)

    # C9-M1 / C10-L3: verify every uploaded front verified & staged (or activated) the EXACT MANIFEST.json hash
    # via admin-only SSH `status` (checking hash match BEFORE rejected_bundles so duplicate SFTP retries don't fail).
    staged_fronts: list[str] = []
    rejected_fronts: dict[str, str] = {}
    if verify_staged:
        pending = set(uploaded)
        ver_key = str(version)
        deadline = time.monotonic() + max(5.0, stage_timeout_s)
        while pending and time.monotonic() < deadline:
            for front in sorted(pending):
                try:
                    st_obj = json.loads(t.ssh(front, "status", timeout=25).decode("utf-8"))
                    if not isinstance(st_obj, dict):
                        continue
                    staged_map = st_obj.get("staged_bundles", {})
                    if isinstance(staged_map, dict) and staged_map.get(ver_key) == expected_manifest_sha256:
                        pending.discard(front)
                        staged_fronts.append(front)
                        continue
                    h = st_obj.get("health", {})
                    active_v = int(h.get("bundle_version", 0) or 0) if isinstance(h, dict) else 0
                    active_sha = str(st_obj.get("active_manifest_sha256", ""))
                    if active_v == version and active_sha == expected_manifest_sha256:
                        pending.discard(front)
                        staged_fronts.append(front)
                        continue
                    rej_map = st_obj.get("rejected_bundles", {})
                    if isinstance(rej_map, dict) and ver_key in rej_map:
                        rejected_fronts[front] = str(rej_map[ver_key])
                        pending.discard(front)
                        continue
                except Exception:
                    pass
            if pending and time.monotonic() < deadline:
                time.sleep(3.0)
        if upload_errors or rejected_fronts or pending:
            total_fronts = len(t.fronts())
            min_quorum = front_quorum(total_fronts)
            partial_ok = (
                allow_partial
                and not rejected_fronts
                and len(staged_fronts) >= min_quorum
            )
            parts: list[str] = []
            if upload_errors:
                parts.append(f"upload_errors={upload_errors}")
            if rejected_fronts:
                parts.append(f"rejected={rejected_fronts}")
            if pending:
                parts.append(f"not_staged_within_{stage_timeout_s:.0f}s={sorted(pending)}")
            if not partial_ok:
                raise RuntimeError(
                    f"publish verification failed for bundle v{version} (staged={sorted(staged_fronts)}): "
                    + "; ".join(parts)
                )
            print(
                f"WARNING: partial publish for bundle v{version} "
                f"(staged={sorted(staged_fronts)}/{total_fronts}): " + "; ".join(parts),
                file=sys.stderr,
            )
    else:
        if upload_errors:
            total_fronts = len(t.fronts())
            min_quorum = front_quorum(total_fronts)
            if not (allow_partial and len(uploaded) >= min_quorum):
                raise RuntimeError(f"publish upload failed for bundle v{version}: {upload_errors}")
            print(
                f"WARNING: partial publish upload for bundle v{version} "
                f"(uploaded={sorted(uploaded)}/{total_fronts}): {upload_errors}",
                file=sys.stderr,
            )
        staged_fronts = list(uploaded)

    failed_pub_fronts = sorted(set(upload_errors.keys()) | set(pending if verify_staged else set()))
    now = int(time.time())
    next_slot = ((now // t.slot_seconds) + 1) * t.slot_seconds
    return {
        "version": version,
        "sde": sde_ts,
        "manifest_sha256": expected_manifest_sha256,
        "fronts": uploaded,
        "staged_fronts": sorted(staged_fronts),
        "partial": bool(failed_pub_fronts),
        "failed_fronts": failed_pub_fronts,
        "bundle_bytes": len(extracted[tar_name]),
        "activates_at_utc": datetime.fromtimestamp(next_slot, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "activates_in_s": next_slot - now,
    }


def rotate_health_auth(
    t: Transport,
    *,
    balancer: str | None = None,
    fronts: tuple[str, ...] | list[str] | None = None,
) -> dict[str, str]:
    """Generate fresh per-front health client-auth keys on *balancer* and atomically replace
    `/var/lib/poc/health-balancer.auth` + live `balancer.auth` on every reachable front (N3).

    Revokes any previously trusted (e.g. seized) balancer immediately.
    """
    target_bal = balancer or t.active_balancer()
    assert_balancer_not_latched(t, target_bal)
    target_fronts = list(fronts) if fronts is not None else list(t.fronts())
    health_map: dict[str, str] = {}
    for front in target_fronts:
        try:
            h_addr = t.ssh(front, "get-health-hostname", timeout=35).decode("utf-8").strip().lower()
        except subprocess.SubprocessError:
            continue
        if _V3_ONION_RE.fullmatch(h_addr):
            health_map[front] = h_addr
    # C8-L5: exclude fronts reporting duplicate health_onions instead of failing the whole fleet.
    by_honion: dict[str, list[str]] = {}
    for fname, honion in health_map.items():
        by_honion.setdefault(honion, []).append(fname)
    conflicting = {f for flist in by_honion.values() if len(flist) > 1 for f in flist}
    if conflicting:
        print(
            f"SECURITY WARNING: duplicate health_onion reported by {sorted(conflicting)}; skipping conflicting fronts",
            file=sys.stderr,
        )
        for cf in conflicting:
            health_map.pop(cf, None)
    if not health_map:
        raise RuntimeError("no non-conflicting front health onion hostnames reachable to rotate health client auth")

    pub_raw = t.ssh(
        target_bal,
        "gen-health-auth",
        input=json.dumps(health_map).encode("utf-8"),
        timeout=60,
    ).decode("utf-8").strip()
    pub_map = json.loads(pub_raw)
    if not isinstance(pub_map, dict) or set(pub_map.keys()) != set(health_map.keys()):
        raise RuntimeError(f"balancer gen-health-auth returned unexpected map: {pub_map!r}")

    for front, auth_line in sorted(pub_map.items()):
        if not _SAFE_NAME_RE.fullmatch(str(front)):
            raise RuntimeError(f"REFUSED: unsafe front name from {target_bal}: {front!r}")
        clean_line = str(auth_line).strip()
        if not _CLIENT_AUTH_RE.fullmatch(clean_line):
            raise RuntimeError(f"invalid client-auth line from {target_bal} for {front}: {clean_line!r}")
        t.ssh(front, "set-health-auth", input=(clean_line + "\n").encode("utf-8"), timeout=45)

    return health_map


def register_fronts(
    t: Transport,
    *,
    rekey: str | None = None,
    balancer: str | None = None,
    allow_partial: bool = True,
    expected_master: str | None = None,
) -> dict[str, Any]:
    """Read current instance & ephemeral health onions over forced-command SSH, update balancer
    config while preserving `dropped.json` (N2 / H4), sync health auth (N3) and stale
    `master_address` (C11-L1), and reload OB.
    """
    target_bal = balancer or t.active_balancer()
    assert_balancer_not_latched(t, target_bal)
    fronts = t.fronts()
    old_addrs: dict[str, str] = {}
    rekey_targets: list[str] = []

    if rekey:
        rekey_targets = list(fronts) if rekey == "all" else [rekey]
        for front in rekey_targets:
            if front not in fronts:
                raise ValueError(f"unknown front: {front!r}")

    # C11-L1: heal any front whose /var/lib/poc/master_address drifted (e.g. down during move-address)
    # by pushing inventory master_address (or explicit expected_master) and rebooting it so ob_config
    # and EndGame allowed_hosts.txt bind to the current master before registration.
    sync_master = str(expected_master or "").strip().lower()
    if not sync_master and (_read_state_str(t, "balancer_status") or "").lower() != "compromised":
        inv_raw = t.read_admin_file("inventory.json")
        if inv_raw:
            try:
                inv_obj = json.loads(inv_raw.decode("utf-8"))
                if isinstance(inv_obj, dict):
                    cand = str(inv_obj.get("master_address", "")).strip().lower()
                    if _V3_ONION_RE.fullmatch(cand):
                        sync_master = cand
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
    master_synced_fronts: list[str] = []
    if _V3_ONION_RE.fullmatch(sync_master):
        for front in fronts:
            try:
                cur_m = t.ssh(front, "get-master-address", timeout=25).decode("utf-8", errors="replace").strip().lower()
            except Exception:
                continue
            if cur_m != sync_master:
                try:
                    t.ssh(front, "set-master-address", input=(sync_master + "\n").encode("ascii"), timeout=30)
                    master_synced_fronts.append(front)
                    if front not in rekey_targets:
                        rekey_targets.append(front)
                except Exception:
                    if not allow_partial:
                        raise

    if rekey_targets:
        for front in rekey_targets:
            try:
                old = t.ssh(front, "get-instance-hostname", timeout=25).decode("utf-8").strip().lower()
                if _V3_ONION_RE.fullmatch(old):
                    old_addrs[front] = old
            except subprocess.SubprocessError:
                pass
            t.reboot_machine(front)

    fronts_payload: list[dict[str, str]] = []
    instances: list[tuple[str, str]] = []
    skipped_fronts: list[str] = []
    health_map: dict[str, str] = {}

    for front in fronts:
        avoid = old_addrs.get(front)
        holder: list[tuple[str, str]] = []

        def try_read(f: str = front, av: str | None = avoid, out: list[tuple[str, str]] = holder) -> bool:
            try:
                inst_raw = t.ssh(f, "get-instance-hostname", timeout=35).decode("utf-8").strip().lower()
                health_raw = t.ssh(f, "get-health-hostname", timeout=35).decode("utf-8").strip().lower()
            except subprocess.SubprocessError:
                return False
            if not _V3_ONION_RE.fullmatch(inst_raw) or (av and inst_raw == av):
                return False
            if not _V3_ONION_RE.fullmatch(health_raw):
                return False
            out.clear()
            out.append((inst_raw, health_raw))
            return True

        wait_s = 180.0 if (front in rekey_targets or not allow_partial) else 60.0
        if not wait_until(try_read, timeout_s=wait_s, interval_s=4.0):
            if not allow_partial or front in rekey_targets:
                raise RuntimeError(f"timed out waiting for valid instance/health hostname from {front}")
            skipped_fronts.append(front)
            continue
        inst, health = holder[0]
        fronts_payload.append({"name": front, "instance": inst, "health": health})
        instances.append((front, inst))
        health_map[front] = health

    if not instances:
        raise RuntimeError("no fronts reachable for registration")

    def bal_ready() -> bool:
        try:
            t.ssh(target_bal, "ping", timeout=30)
            return True
        except subprocess.SubprocessError:
            return False

    if not wait_until(bal_ready, timeout_s=120.0, interval_s=4.0):
        raise RuntimeError(f"balancer {target_bal} not reachable over SSH")

    # L-D: preserve existing balancer `fronts.json` entries for any non-rekeyed fronts that
    # temporarily failed SSH during `allow_partial=True`, so transient blips never silently
    # remove healthy fronts from service!
    preserved_fronts: list[str] = []
    if skipped_fronts:
        try:
            bal_st_raw = t.ssh(target_bal, "status", timeout=30).decode("utf-8").strip()
            bal_st = json.loads(bal_st_raw)
            existing_by_name = {
                str(e["name"]): e
                for e in bal_st.get("fronts", [])
                if isinstance(e, dict) and e.get("name") and e.get("instance")
            }
            for sfront in list(skipped_fronts):
                prev = existing_by_name.get(sfront)
                if prev is not None:
                    fronts_payload.append(
                        {
                            "name": sfront,
                            "instance": str(prev["instance"]).strip().lower(),
                            "health": str(prev.get("health", "")).strip().lower(),
                        }
                    )
                    preserved_fronts.append(sfront)
        except Exception:
            pass

    # C8-L5: if a compromised front mimics another front's health_onion, exclude the conflicting
    # fronts with a loud alert rather than letting gen-health-auth abort registration for all fronts.
    by_honion: dict[str, list[str]] = {}
    for fname, honion in health_map.items():
        by_honion.setdefault(honion, []).append(fname)
    conflicting_fronts = sorted(f for flist in by_honion.values() if len(flist) > 1 for f in flist)
    if conflicting_fronts:
        print(
            f"SECURITY WARNING: duplicate health_onion reported by {conflicting_fronts}; excluding from registration",
            file=sys.stderr,
        )
        conflict_set = set(conflicting_fronts)
        for cf in conflicting_fronts:
            health_map.pop(cf, None)
        fronts_payload = [f for f in fronts_payload if f["name"] not in conflict_set]
        instances = [(n, a) for n, a in instances if n not in conflict_set]
        if not health_map or not instances:
            raise RuntimeError(f"all reachable fronts had conflicting health_onions: {conflicting_fronts}")

    # N3 + H1 + C8-C1: pair target balancer's health client-auth with each reachable front's
    # live ephemeral health onion, strictly verifying response keys against health_map & _SAFE_NAME_RE.
    pub_raw = t.ssh(
        target_bal,
        "gen-health-auth",
        input=json.dumps(health_map).encode("utf-8"),
        timeout=60,
    ).decode("utf-8").strip()
    pub_map = json.loads(pub_raw)
    if not isinstance(pub_map, dict) or set(pub_map.keys()) != set(health_map.keys()):
        raise RuntimeError(
            f"REFUSED: balancer {target_bal} gen-health-auth returned unexpected keys "
            f"(expected {sorted(health_map.keys())}, got {sorted(pub_map.keys()) if isinstance(pub_map, dict) else type(pub_map).__name__})"
        )
    for fname, auth_line in sorted(pub_map.items()):
        if not _SAFE_NAME_RE.fullmatch(str(fname)):
            raise RuntimeError(f"REFUSED: unsafe front name from {target_bal}: {fname!r}")
        clean_line = str(auth_line).strip()
        if not _CLIENT_AUTH_RE.fullmatch(clean_line):
            raise RuntimeError(f"invalid health client-auth line for {fname}: {clean_line!r}")
        t.ssh(fname, "set-health-auth", input=(clean_line + "\n").encode("utf-8"), timeout=45)

    # N2 / H4: balancer's `update-fronts` forced command preserves dropped.json unless a front
    # was explicitly rekeyed AND its instance address changed, and excludes still-dropped fronts
    # from /run/ob/config.yaml.
    clear_names = list(rekey_targets) if rekey else []
    upd_raw = t.ssh(
        target_bal,
        "update-fronts",
        input=json.dumps({"fronts": fronts_payload, "clear_names": clear_names}).encode("utf-8"),
        timeout=60,
    ).decode("utf-8").strip()
    ob_state = t.reload_balancer_ob(target_bal)

    return {
        "balancer": target_bal,
        "instances": {name: addr for name, addr in instances},
        "skipped_fronts": skipped_fronts,
        "preserved_skipped_fronts": preserved_fronts,
        "master_synced_fronts": master_synced_fronts,
        "conflicting_health_onions": conflicting_fronts,
        "onionbalance": ob_state,
        "update": json.loads(upd_raw) if upd_raw else {},
    }


def reboot_balancer(t: Transport, *, target: str | None = None) -> dict[str, Any]:
    """Fail-closed planned balancer reboot: open 600s window, reboot, reprovision master.key, verify, close window."""
    target_bal = target or t.active_balancer()
    assert_is_balancer(t, target_bal, require_enrolled=(t.mode_name not in {"poc", "live"}))
    assert_balancer_not_latched(t, target_bal)

    now_ts = int(time.time())
    t.write_admin_file("state/planned_reboot", f"{now_ts}\n".encode("ascii"), mode=0o600)

    t.reboot_machine(target_bal)

    def ssh_ok() -> bool:
        try:
            t.ssh(target_bal, "ping", timeout=30)
            return True
        except subprocess.SubprocessError:
            return False

    if not wait_until(ssh_ok, timeout_s=180.0, interval_s=4.0):
        raise RuntimeError(f"balancer {target_bal} did not return over SSH within 180s after planned reboot")

    # Verify window is still valid before exporting master key from vault.
    window_raw = _read_state_str(t, "planned_reboot")
    if not window_raw or (time.time() - float(window_raw)) > PLANNED_REBOOT_WINDOW_S:
        raise PermissionError("planned reboot window expired (>600s); treat as compromised")

    key_bytes = t.vault_export_key("master")
    if not key_bytes:
        raise RuntimeError("vault exported empty master key")

    t.ssh(target_bal, "push-master-key", input=key_bytes, timeout=60)
    t.ssh(target_bal, "ensure-config", timeout=60)
    ob_state = t.reload_balancer_ob(target_bal)
    # C10-L2: refresh persisted boot_id baseline so watchdog does not false-LOSS if stopped during planned reboot.
    try:
        new_boot_id = t.ssh(target_bal, "get-boot-id", timeout=20).decode("utf-8", errors="replace").strip()
        if new_boot_id:
            t.write_admin_file(f"state/balancer_boot_id_{target_bal}", (new_boot_id + "\n").encode("utf-8"))
    except Exception:
        t.delete_admin_file(f"state/balancer_boot_id_{target_bal}")
    t.delete_admin_file("state/planned_reboot")

    return {
        "target": target_bal,
        "onionbalance": ob_state,
        "window_cleared": True,
    }


def enroll_machine(
    t: Transport,
    *,
    name: str,
    role: str,
    enrollment: dict[str, Any],
    out_dir: Path | None = None,
    bootstrap_ssh: str | None = None,
    bootstrap_host_key: str | None = None,
    allow_no_balancer_auth: bool = False,
    auth_balancer: str | None = None,
) -> dict[str, Any]:
    """Automate Prod §5.3 enrollment: generate per-machine keys, pin host key, emit apply-public.sh."""
    name = str(name).strip()
    if not _SAFE_NAME_RE.fullmatch(name):
        raise ValueError(f"invalid machine name {name!r}: must match {_SAFE_NAME_RE.pattern}")
    if role not in {"front", "balancer"}:
        raise ValueError(f"role must be 'front' or 'balancer', got {role!r}")
    admin_onion = str(enrollment["admin_onion"]).strip().lower()
    ssh_host_key = str(enrollment["ssh_host_key"]).strip()
    health_onion = str(enrollment.get("health_onion", "")).strip().lower()

    if not _V3_ONION_RE.fullmatch(admin_onion):
        raise ValueError(f"invalid admin_onion: {admin_onion!r}")
    if role == "front" and not _V3_ONION_RE.fullmatch(health_onion):
        raise ValueError(f"front enrollment requires valid health_onion, got {health_onion!r}")
    if bootstrap_ssh and not bootstrap_host_key:
        raise ValueError(
            "REFUSED: --bootstrap-ssh requires --bootstrap-host-key to pin the bootstrap SSH host key (N15). "
            "Prefer running apply-public-<name>.sh over the VPS provider web console."
        )
    # C8-L3: never regenerate per-machine SSH/client-auth keys while discarding apply-public-<name>.sh!
    if out_dir is None and not bootstrap_ssh:
        raise ValueError(
            "REFUSED: --out <dir> (or --bootstrap-ssh + --bootstrap-host-key) is required so the "
            "generated apply-public-<name>.sh script is not discarded after rotating admin keys."
        )
    # C10-M1: refuse enrolling any permanently burned node name, admin_onion, or SSH host key.
    assert_not_burned(t, name, admin_onion=admin_onion, ssh_host_key=ssh_host_key)

    # C12-L2: check balancer latch BEFORE admin_python mutates keys/inventory/known_hosts!
    if role == "front" and not allow_no_balancer_auth:
        bal_pre = auth_balancer or t.active_balancer()
        assert_balancer_not_latched(t, bal_pre)

    # C12-M1 & C12-L1: refuse re-enrolling or aliasing the seized/active balancer while latched
    # or during an address move, AND refuse duplicate admin_onion / ssh_host_key / health_onion
    # across different node names in inventory.json & known_hosts.
    hk_short = _normalize_hk_short(ssh_host_key)
    inv_raw_cur = t.read_admin_file("inventory.json")
    inv_cur: dict[str, Any] = {}
    if inv_raw_cur:
        try:
            parsed_inv = json.loads(inv_raw_cur.decode("utf-8"))
            if isinstance(parsed_inv, dict):
                inv_cur = parsed_inv
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
    kh_by_onion: dict[str, str] = {}
    kh_raw_cur = t.read_admin_file("ssh/known_hosts")
    if kh_raw_cur:
        for ln in kh_raw_cur.decode("utf-8", errors="replace").splitlines():
            parts = ln.strip().split()
            if len(parts) >= 3:
                kh_by_onion[parts[0].lower()] = f"{parts[1]} {parts[2]}"

    status_flag_cur = (_read_state_str(t, "balancer_status") or "").lower()
    ms_raw_cur = t.read_admin_file("state/move_state.json")
    if status_flag_cur == "compromised" or ms_raw_cur is not None:
        protected_names: set[str] = set()
        protected_onions: set[str] = set()
        protected_hks: set[str] = set()
        act_b = t.active_balancer()
        if act_b:
            protected_names.add(act_b)
            ao, ahk = _node_burned_kwargs(t, act_b)
            if ao:
                protected_onions.add(ao)
            if ahk:
                protected_hks.add(_normalize_hk_short(ahk))
        if ms_raw_cur:
            try:
                ms_obj = json.loads(ms_raw_cur.decode("utf-8"))
                if isinstance(ms_obj, dict):
                    ob = str(ms_obj.get("old_balancer", "")).strip()
                    if ob:
                        protected_names.add(ob)
                    oo = str(ms_obj.get("old_balancer_onion", "")).strip().lower()
                    if oo:
                        protected_onions.add(oo)
                    ohk = str(ms_obj.get("old_balancer_ssh_host_key", "")).strip()
                    if ohk:
                        protected_hks.add(_normalize_hk_short(ohk))
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
        if name in protected_names:
            raise PermissionError(
                f"REFUSED: cannot re-enroll active/seized balancer {name!r} while latched or moving."
            )
        if admin_onion in protected_onions:
            raise PermissionError(
                f"REFUSED: admin_onion {admin_onion!r} belongs to active/seized balancer; cannot alias while latched or moving."
            )
        if hk_short and hk_short in protected_hks:
            raise PermissionError(
                "REFUSED: ssh_host_key belongs to active/seized balancer; cannot alias while latched or moving."
            )

    for other_name, other_meta in inv_cur.items():
        if other_name == name or not isinstance(other_meta, dict):
            continue
        other_onion = str(other_meta.get("admin_onion", "")).strip().lower()
        if other_onion and other_onion == admin_onion:
            raise PermissionError(
                f"REFUSED: admin_onion {admin_onion!r} is already enrolled under node {other_name!r} (C12-L1)."
            )
        other_hk = kh_by_onion.get(other_onion, "") if other_onion else ""
        if hk_short and other_hk and _normalize_hk_short(other_hk) == hk_short:
            raise PermissionError(
                f"REFUSED: ssh_host_key is already enrolled under node {other_name!r} (C12-L1)."
            )
        other_health = str(other_meta.get("health_onion", "")).strip().lower()
        if health_onion and other_health and other_health == health_onion:
            raise PermissionError(
                f"REFUSED: health_onion {health_onion!r} is already enrolled under node {other_name!r} (C12-L1)."
            )

    # Generate per-machine SSH + X25519 client-auth keys inside admin compartment, returning ONLY public materials.
    gen_script = r"""
import json, os, re, subprocess, sys
from pathlib import Path
from pocblog.clientauth import auth_file_line, auth_private_line, generate_keypair

req = json.loads(sys.stdin.read())
name = req["name"]
role = req["role"]
admin_onion = req["admin_onion"]
health_onion = req.get("health_onion", "")
hk_parts = req["ssh_host_key"].split()
if len(hk_parts) < 2:
    raise RuntimeError("invalid ssh_host_key")
host_key_line = f"{admin_onion} {hk_parts[0]} {hk_parts[1]}"

home = Path(req["admin_home"])
ssh_dir = home / "ssh"
auth_dir = home / "auth"
ssh_dir.mkdir(parents=True, exist_ok=True)
os.chmod(ssh_dir, 0o700)
auth_dir.mkdir(parents=True, exist_ok=True)
os.chmod(auth_dir, 0o700)

def gen_key(path: Path) -> str:
    # Always generate fresh keys on enrollment/replacement so burned keys are never reused.
    for p in (path, path.with_name(path.name + ".pub")):
        if p.exists():
            p.unlink()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True)
    os.chmod(path, 0o600)
    pub = path.with_name(path.name + ".pub")
    os.chmod(pub, 0o644)
    return pub.read_text(encoding="utf-8").strip()

admin_pub = gen_key(ssh_dir / f"{name}_admin")
pub_b32, priv_b32 = generate_keypair()
no_suffix = admin_onion[:-6]
auth_priv = auth_dir / f"{name}.auth_private"
auth_priv.write_text(auth_private_line(no_suffix, priv_b32) + "\n", encoding="utf-8")
os.chmod(auth_priv, 0o600)

socks = os.environ.get("ONIONBLOG_TOR_SOCKS", "127.0.0.1:9050")
cfg_path = ssh_dir / "config"
existing = cfg_path.read_text(encoding="utf-8") if cfg_path.is_file() else ""
blocks = [b.strip() for b in re.split(r"\n{2,}", existing) if b.strip()]
kept = [b for b in blocks if not b.splitlines()[0].strip().startswith(f"Match originalhost {name} ")]

kept.append("\n".join([
    f"Match originalhost {name} !user inbox",
    f"    HostName {admin_onion}",
    "    User ops",
    f"    IdentityFile {ssh_dir}/{name}_admin",
    "    StrictHostKeyChecking yes",
    f"    UserKnownHostsFile {ssh_dir}/known_hosts",
    "    IdentitiesOnly yes",
    f"    ProxyCommand nc -X 5 -x {socks} %h %p",
    "    ConnectTimeout 30",
    "    ServerAliveInterval 15",
    "    ServerAliveCountMax 3",
]))

result = {"admin_pub": admin_pub, "operator_auth": auth_file_line(pub_b32)}
if role == "front":
    inbox_pub = gen_key(ssh_dir / f"{name}_inbox")
    result["inbox_pub"] = inbox_pub
    kept.append("\n".join([
        f"Match originalhost {name} user inbox",
        f"    HostName {admin_onion}",
        "    User inbox",
        f"    IdentityFile {ssh_dir}/{name}_inbox",
        "    StrictHostKeyChecking yes",
        f"    UserKnownHostsFile {ssh_dir}/known_hosts",
        "    IdentitiesOnly yes",
        f"    ProxyCommand nc -X 5 -x {socks} %h %p",
        "    ConnectTimeout 30",
        "    ServerAliveInterval 15",
        "    ServerAliveCountMax 3",
    ]))

cfg_path.write_text("\n\n".join(kept) + "\n", encoding="utf-8")
os.chmod(cfg_path, 0o600)

inv_path = home / "inventory.json"
inv = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.is_file() else {}
old_onion = inv.get(name, {}).get("admin_onion") if isinstance(inv.get(name), dict) else None
entry = {"admin_onion": admin_onion, "role": role}
if role == "front":
    entry["health_onion"] = health_onion
inv[name] = entry
inv_path.write_text(json.dumps(inv, indent=2, sort_keys=True) + "\n", encoding="utf-8")
os.chmod(inv_path, 0o644)

kh_path = ssh_dir / "known_hosts"
kh_lines = kh_path.read_text(encoding="utf-8").splitlines() if kh_path.is_file() else []
drop = {admin_onion}
if old_onion:
    drop.add(str(old_onion).strip().lower())
kept_kh = [ln for ln in kh_lines if ln.strip() and ln.strip().split()[0].lower() not in drop]
kept_kh.append(host_key_line)
kh_path.write_text("\n".join(kept_kh) + "\n", encoding="utf-8")
os.chmod(kh_path, 0o644)

print(json.dumps(result, sort_keys=True))
"""
    admin_home = "/home/op" if t.mode_name in {"poc", "live"} else str(getattr(t, "cfg").admin_home)
    pub_raw = t.admin_python(
        gen_script,
        input=json.dumps(
            {
                "name": name,
                "role": role,
                "admin_onion": admin_onion,
                "health_onion": health_onion,
                "ssh_host_key": ssh_host_key,
                "admin_home": admin_home,
            }
        ).encode("utf-8"),
        timeout=60,
    ).decode("utf-8").strip()
    pub_materials = json.loads(pub_raw)

    # For a front, generate a fresh balancer->front health client-auth keypair inside the target
    # balancer (N3 / N17 / C11-L3). When allow_no_balancer_auth is True (cold init or balancer switch
    # before the new balancer is locked down), skip gen-health-auth completely rather than ever
    # contacting a potentially latched/seized old active_balancer.
    balancer_auth = ""
    content_gpg_b64 = ""
    master_addr = ""
    if role == "front":
        if not allow_no_balancer_auth:
            bal = auth_balancer or t.active_balancer()
            assert_balancer_not_latched(t, bal)
            try:
                pub_raw_bal = t.ssh(
                    bal,
                    "gen-health-auth",
                    input=json.dumps({name: health_onion}).encode("utf-8"),
                    timeout=45,
                ).decode("utf-8").strip()
                pub_map = json.loads(pub_raw_bal)
                cand_auth = str(pub_map.get(name, "")).strip()
                if not _CLIENT_AUTH_RE.fullmatch(cand_auth):
                    raise RuntimeError(f"invalid client-auth line from {bal}: {cand_auth!r}")
                balancer_auth = cand_auth
            except Exception as exc:
                raise RuntimeError(
                    f"failed to generate health client-auth key on balancer {bal} for {name}: {exc}. "
                    "Ensure the balancer is enrolled and reachable first (or pass allow_no_balancer_auth during cold init)."
                ) from exc

        try:
            content_gpg_b64 = base64.b64encode(t.sign_export_content_pub(armored=False)).decode("ascii")
        except Exception:
            content_gpg_b64 = ""
        try:
            master_addr = resolve_master_address(t)
        except Exception:
            master_addr = ""

    # Render single self-contained apply-public-<name>.sh containing ONLY public files + lockdown trigger.
    lines = [
        "#!/usr/bin/env bash",
        f"# Public-materials enrollment & lockdown script for {name} ({role}).",
        "# Contains ZERO private keys. Run as root on the target VPS.",
        "set -euo pipefail",
        "mkdir -p /var/lib/poc/ssh /var/lib/poc/admin-onion/authorized_clients",
        "cat > /var/lib/poc/admin-onion/authorized_clients/operator.auth <<'EOF'",
        pub_materials["operator_auth"],
        "EOF",
        "cat > /var/lib/poc/ssh/admin.pub <<'EOF'",
        pub_materials["admin_pub"],
        "EOF",
        "chown debian-tor:debian-tor /var/lib/poc/admin-onion/authorized_clients/operator.auth",
        "chmod 0600 /var/lib/poc/admin-onion/authorized_clients/operator.auth",
        "chown root:root /var/lib/poc/ssh/admin.pub && chmod 0644 /var/lib/poc/ssh/admin.pub",
    ]
    if role == "front":
        lines.extend([
            "mkdir -p /run/onion/health-onion/authorized_clients",
            "cat > /var/lib/poc/ssh/inbox.pub <<'EOF'",
            pub_materials["inbox_pub"],
            "EOF",
            "chown root:root /var/lib/poc/ssh/inbox.pub && chmod 0644 /var/lib/poc/ssh/inbox.pub",
        ])
        if balancer_auth:
            lines.extend([
                "cat > /var/lib/poc/health-balancer.auth <<'EOF'",
                balancer_auth,
                "EOF",
                "chown debian-tor:debian-tor /var/lib/poc/health-balancer.auth && chmod 0600 /var/lib/poc/health-balancer.auth",
                "install -o debian-tor -g debian-tor -m 0600 /var/lib/poc/health-balancer.auth /run/onion/health-onion/authorized_clients/balancer.auth",
            ])
        if content_gpg_b64:
            lines.extend([
                f"echo '{content_gpg_b64}' | base64 -d > /var/lib/poc/content.gpg",
                "chown root:root /var/lib/poc/content.gpg && chmod 0644 /var/lib/poc/content.gpg",
            ])
        if master_addr:
            if not _V3_ONION_RE.fullmatch(master_addr):
                raise RuntimeError(f"invalid master_addr: {master_addr!r}")
            lines.extend([
                f"printf '%s\\n' '{master_addr}' > /var/lib/poc/master_address",
                "chown root:root /var/lib/poc/master_address && chmod 0644 /var/lib/poc/master_address",
            ])
    lines.extend([
        'if [[ -x /usr/local/sbin/onionblog-lockdown ]]; then /usr/local/sbin/onionblog-lockdown; fi',
        f"printf 'ENROLLED %s (%s) OK\\n' '{name}' '{role}'",
    ])
    apply_script = "\n".join(lines) + "\n"

    apply_path: str | None = None
    if out_dir is not None:
        out_dir = Path(out_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        p = out_dir / f"apply-public-{name}.sh"
        p.write_text(apply_script, encoding="utf-8")
        os.chmod(p, 0o755)
        apply_path = str(p)

    t.reload_admin_tor()
    # C10-L2: clear any stale persisted boot_id baseline when enrolling/replacing a balancer.
    if role == "balancer":
        t.delete_admin_file(f"state/balancer_boot_id_{name}")

    if bootstrap_ssh and bootstrap_host_key:
        # N15: pin the bootstrap host key strictly instead of TOFU.
        with tempfile.NamedTemporaryFile("w", prefix="boot-kh-", delete=False, encoding="utf-8") as kh_fh:
            kh_path = Path(kh_fh.name)
            host_only = bootstrap_ssh.rsplit("@", 1)[-1]
            kh_fh.write(f"{host_only} {bootstrap_host_key.strip()}\n")
        try:
            run_cmd(
                [
                    "ssh",
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", f"UserKnownHostsFile={kh_path}",
                    "--",
                    bootstrap_ssh,
                    "bash -s",
                ],
                input=apply_script.encode("utf-8"),
                timeout=120,
            )
        finally:
            try:
                kh_path.unlink()
            except OSError:
                pass

    return {
        "name": name,
        "role": role,
        "admin_onion": admin_onion,
        "health_onion": health_onion or None,
        "balancer_health_auth_updated": bool(balancer_auth),
        "apply_script_path": apply_path,
    }


def verify_integrity(t: Transport) -> dict[str, Any]:
    """Weekly integrity probe (§6.5): verify all fronts serve identical files & valid PGP signatures."""
    identity_gpg = t.vault_export_identity_pub(armored=False)
    content_gpg = t.sign_export_content_pub(armored=False)

    manifests: dict[str, dict[str, str]] = {}
    artifacts_by_front: dict[str, dict[str, bytes]] = {}
    errors: list[str] = []

    for front in t.fronts():
        try:
            raw = t.ssh(front, "manifest", timeout=30).decode("utf-8").strip()
            parsed = json.loads(raw)
            manifests[front] = parsed["file_hashes"]
            artifacts_by_front[front] = {
                k: base64.b64decode(v) for k, v in parsed["signed_artifacts"].items()
            }
        except Exception as exc:
            errors.append(f"{front}: failed to fetch manifest: {exc}")

    # 1. Cross-front file-hash consistency check
    consistent = True
    ref_front = next(iter(manifests), None)
    if ref_front is None:
        consistent = False
        errors.append("no fronts reachable for integrity verification")
    else:
        ref_hashes = manifests[ref_front]
        for fname, hmap in manifests.items():
            if hmap != ref_hashes:
                consistent = False
                errors.append(f"{fname} file hashes differ from {ref_front}")

    # 2. Cryptographic gpgv verification of address.txt.asc, MANIFEST.txt.asc (M10/N18), and every post's source.md.asc
    verified_posts: list[str] = []
    address_statement_ok = False
    manifest_verified = False
    expected_master = ""
    try:
        expected_master = resolve_master_address(t)
    except Exception:
        expected_master = ""

    warnings: list[str] = []
    with tempfile.TemporaryDirectory(prefix="onionblog-verify-") as tmp_str:
        tmp = Path(tmp_str)
        id_ring = tmp / "identity.gpg"
        ct_ring = tmp / "content.gpg"
        id_ring.write_bytes(identity_gpg)
        ct_ring.write_bytes(content_gpg)

        if ref_front is not None:
            arts = artifacts_by_front[ref_front]
            ref_hashes = manifests[ref_front]
            stmt_bytes = arts.get("address.txt.asc")
            if not stmt_bytes:
                errors.append("missing address.txt.asc on active site")
            else:
                stmt_file = tmp / "address.txt.asc"
                stmt_file.write_bytes(stmt_bytes)
                res = run_cmd(
                    ["gpgv", "--keyring", str(id_ring), "--output", "-", str(stmt_file)],
                    check=False,
                    timeout=20,
                )
                if res.returncode != 0:
                    errors.append(f"address.txt.asc gpgv failed: {res.stderr.decode('utf-8', errors='replace').strip()}")
                else:
                    try:
                        parsed_stmt = parse_statement(res.stdout.decode("utf-8", errors="replace"))
                        now_utc = datetime.now(timezone.utc)
                        if parsed_stmt.serial is None or parsed_stmt.serial < 1:
                            errors.append(f"address.txt.asc missing valid serial: {parsed_stmt.serial!r}")
                        elif not parsed_stmt.valid_until:
                            errors.append("address.txt.asc missing valid-until")
                        else:
                            vu_dt = datetime.strptime(parsed_stmt.valid_until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                            if vu_dt <= now_utc:
                                errors.append(f"address.txt.asc expired at {parsed_stmt.valid_until}")
                            elif expected_master and parsed_stmt.current != expected_master:
                                errors.append(f"address.txt.asc current ({parsed_stmt.current}) != active master ({expected_master})")
                            else:
                                address_statement_ok = True
                                days_left = (vu_dt - now_utc).total_seconds() / 86400.0
                                if days_left <= 14.0:
                                    warnings.append(
                                        f"address.txt.asc expires in {days_left:.1f} days ({parsed_stmt.valid_until}); "
                                        "run `ops/blogctl renew-statement` to renew and publish."
                                    )
                    except Exception as exc:
                        errors.append(f"address.txt.asc parse failed: {exc}")

            man_bytes = arts.get("MANIFEST.txt.asc")
            if man_bytes is None:
                errors.append("missing MANIFEST.txt.asc on active site (N18)")
            else:
                man_file = tmp / "MANIFEST.txt.asc"
                man_file.write_bytes(man_bytes)
                mres = run_cmd(
                    ["gpgv", "--keyring", str(ct_ring), "--output", "-", str(man_file)],
                    check=False,
                    timeout=20,
                )
                if mres.returncode != 0:
                    errors.append(f"MANIFEST.txt.asc gpgv failed: {mres.stderr.decode('utf-8', errors='replace').strip()}")
                else:
                    manifest_entries: dict[str, str] = {}
                    for line in mres.stdout.decode("utf-8", errors="replace").splitlines():
                        parts = line.strip().split("  ", 1)
                        if len(parts) != 2:
                            continue
                        exp_sha, rel_p = parts
                        manifest_entries[rel_p] = exp_sha
                    man_ok = bool(manifest_entries)
                    if not manifest_entries:
                        errors.append("MANIFEST.txt.asc contains zero file entries")
                    for rel_p, exp_sha in manifest_entries.items():
                        if ref_hashes.get(rel_p) != exp_sha:
                            man_ok = False
                            errors.append(f"MANIFEST.txt.asc sha256 mismatch for {rel_p}")
                    # N18: reject any extra/unlisted files served outside MANIFEST.txt.asc + bundle MANIFEST.json.
                    extra_files = sorted(
                        set(ref_hashes.keys()) - set(manifest_entries.keys()) - {"MANIFEST.txt.asc", "MANIFEST.json"}
                    )
                    if extra_files:
                        man_ok = False
                        errors.append(f"extra files served outside MANIFEST.txt.asc: {extra_files}")
                    mjson_bytes = arts.get("MANIFEST.json")
                    if mjson_bytes is not None:
                        try:
                            mjson = json.loads(mjson_bytes.decode("utf-8"))
                            mj_files = mjson.get("files") if isinstance(mjson, dict) else None
                            expected_mj = {k: v for k, v in ref_hashes.items() if k != "MANIFEST.json"}
                            if not isinstance(mj_files, dict) or mj_files != expected_mj:
                                man_ok = False
                                errors.append("MANIFEST.json files map does not match served file hashes")
                        except Exception as exc:
                            man_ok = False
                            errors.append(f"MANIFEST.json parse failed: {exc}")
                    manifest_verified = man_ok

            for rel, md_bytes in sorted(arts.items()):
                if not rel.endswith("/source.md"):
                    continue
                sig_rel = rel + ".asc"
                sig_bytes = arts.get(sig_rel)
                if not sig_bytes:
                    errors.append(f"missing detached signature {sig_rel}")
                    continue
                md_f = tmp / "post.md"
                sig_f = tmp / "post.md.asc"
                md_f.write_bytes(md_bytes)
                sig_f.write_bytes(sig_bytes)
                res = run_cmd(["gpgv", "--keyring", str(ct_ring), str(sig_f), str(md_f)], check=False, timeout=20)
                if res.returncode == 0:
                    verified_posts.append(rel)
                else:
                    errors.append(f"{sig_rel} gpgv failed: {res.stderr.decode('utf-8', errors='replace').strip()}")

    return {
        "ok": consistent and address_statement_ok and manifest_verified and len(errors) == 0,
        "fronts_checked": sorted(manifests.keys()),
        "cross_front_consistent": consistent,
        "file_count": len(manifests[ref_front]) if ref_front else 0,
        "address_statement_verified": address_statement_ok,
        "manifest_verified": manifest_verified,
        "verified_posts": verified_posts,
        "warnings": warnings,
        "errors": errors,
    }


def renew_statement(t: Transport, *, publish: bool = True) -> dict[str, Any]:
    """Re-sign `/address.txt.asc` via offline vault (`--derive`), write to build, and publish (C8-L4 / C9-L2)."""
    st = t.vault_status()
    cur = str(st.get("master", "")).strip().lower()
    bak = str(st.get("backup", "")).strip().lower()
    if not (_V3_ONION_RE.fullmatch(cur) and _V3_ONION_RE.fullmatch(bak)):
        raise RuntimeError(f"vault status returned invalid addresses: {st!r}")
    comp = st.get("compromised")
    supersedes = "none"
    if isinstance(comp, list) and comp:
        last_comp = str(comp[-1]).strip().lower()
        if _V3_ONION_RE.fullmatch(last_comp):
            supersedes = last_comp
    else:
        # C10-L1 fallback: check admin inventory.json supersedes if vault_status lacked `compromised`.
        inv_raw = t.read_admin_file("inventory.json")
        if inv_raw:
            try:
                inv = json.loads(inv_raw.decode("utf-8"))
                cand_sup = str(inv.get("supersedes", "")).strip().lower() if isinstance(inv, dict) else ""
                if _V3_ONION_RE.fullmatch(cand_sup):
                    supersedes = cand_sup
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
    stmt_bytes = t.vault_sign_statement(cur, bak, supersedes)
    t.write_build_file("static/address.txt.asc", stmt_bytes)
    pub_res = publish_site(t) if publish else None
    return {
        "ok": True,
        "current": cur,
        "backup": bak,
        "supersedes": supersedes,
        "statement_bytes": len(stmt_bytes),
        "published": pub_res,
    }


def rekey_fronts_staggered(
    t: Transport,
    *,
    fronts: list[str] | None = None,
    balancer: str | None = None,
) -> dict[str, Any]:
    """Staggered one-at-a-time front re-keying (M-5: bounds undetected seized-front live clone <= 24h)."""
    target_bal = balancer or t.active_balancer()
    assert_balancer_not_latched(t, target_bal)
    targets = fronts or list(t.fronts())
    for f in targets:
        if f not in t.fronts():
            raise ValueError(f"unknown front: {f!r}")

    results: list[dict[str, Any]] = []
    errors: list[str] = []
    for front in targets:
        try:
            reg = register_fronts(t, rekey=front, balancer=target_bal, allow_partial=True)
            results.append({"front": front, "new_instance": reg["instances"].get(front, ""), "ok": True})
        except Exception as exc:
            msg = f"ALERT: staggered rekey of {front} failed: {exc}"
            print(msg, file=sys.stderr, flush=True)
            errors.append(msg)
            results.append({"front": front, "ok": False, "error": str(exc)})
            # L-D: ensure remaining healthy fronts stay registered before halting.
            try:
                register_fronts(t, balancer=target_bal, allow_partial=True)
            except Exception:
                pass
            break
    if errors:
        raise RuntimeError("; ".join(errors))
    return {"balancer": target_bal, "rekeyed": results}


def rolling_upgrade(
    t: Transport,
    *,
    fronts: list[str] | None = None,
    dry_run: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Weekly rolling OS security upgrade across fronts strictly one at a time over Tor APT (N7/H12)."""
    assert_balancer_not_latched(t, t.active_balancer())
    targets = fronts or list(t.fronts())
    for f in targets:
        if f not in t.fronts():
            raise ValueError(f"unknown front: {f!r}")

    pre = fleet_status(t)
    if not force and not dry_run and pre["healthy_fronts"] < max(1, pre["total_fronts"] - 1):
        raise RuntimeError(
            f"refusing rolling upgrade: only {pre['healthy_fronts']}/{pre['total_fronts']} fronts healthy (pass --force to override)"
        )

    results: list[dict[str, Any]] = []
    for front in targets:
        if dry_run:
            results.append({"front": front, "action": "dry_run", "note": "would run allowlisted `upgrade-tor` and rekey"})
            continue

        # Run allowlisted Tor-mirror apt upgrade via forced command (no arbitrary root shell).
        t.ssh(front, "upgrade-tor", timeout=600)
        register_fronts(t, rekey=front)

        # Wait until this front is healthy again before moving to the next front.
        def front_healthy(f: str = front) -> bool:
            try:
                raw = t.ssh(f, "status", timeout=25)
                st = json.loads(raw.decode("utf-8")).get("health", {})
                return st.get("selfcheck") == "ok"
            except Exception:
                return False

        healthy = wait_until(front_healthy, timeout_s=180.0, interval_s=5.0)
        results.append({"front": front, "upgraded": True, "rebooted": True, "healthy_after": healthy})
        if not healthy and not force:
            raise RuntimeError(f"{front} did not return to selfcheck=ok after upgrade; halting rolling upgrade")

    return {"dry_run": dry_run, "results": results}


def run_drill(t: Transport, month: int) -> dict[str, Any]:
    """Run one of the 4 monthly rotating operational drills from Prod §6.5."""
    if month == 1:
        # Month 1: Unannounced front rekey + re-registration + verify master descriptor recovery
        target_front = t.fronts()[-1]
        reg = register_fronts(t, rekey=target_front)
        master_addr = resolve_master_address(t)

        def all_published() -> bool:
            st = fleet_status(t)
            return st["master_descriptor"]["ok"] and st["master_descriptor"]["per_front_published"].get(target_front, 0) > 0

        recovered = wait_until(all_published, timeout_s=180.0, interval_s=8.0)
        return {
            "drill": "month_1_front_rekey",
            "front": target_front,
            "new_instance": reg["instances"][target_front],
            "recovered_in_master_descriptor": recovered,
            "ok": recovered,
        }

    if month == 2:
        # Month 2: Planned balancer reboot + 600s window reprovision
        rb = reboot_balancer(t)
        master_addr = resolve_master_address(t)

        def desc_ok() -> bool:
            d = fetch_master_descriptor(t, master_addr, timeout_s=15.0)
            return bool(d.get("ok")) and int(d.get("intro_count", 0)) >= len(t.fronts())

        ok = wait_until(desc_ok, timeout_s=150.0, interval_s=6.0)
        return {"drill": "month_2_planned_balancer_reboot", "reboot": rb, "descriptor_healthy": ok, "ok": ok}

    if month == 3:
        # Month 3: Full clean-room signature & cross-front consistency verification
        res = verify_integrity(t)
        return {"drill": "month_3_signature_verification", **res}

    if month == 4:
        # Month 4: Leak-check regression test (non-destructive: tests on a temp copy in build compartment)
        if t.mode_name in {"poc", "live"}:
            # Run inside op-build on a temporary copy so real /work/site is untouched.
            script = r"""
import shutil, subprocess, sys, tempfile
from pathlib import Path

with tempfile.TemporaryDirectory(prefix="drill4-") as tmp:
    tpath = Path(tmp)
    site_copy = tpath / "site"
    shutil.copytree("/work/site", site_copy)
    (site_copy / "content" / "posts" / "leak-drill.md").write_text(
        "---\ntitle: Drill\ndate: 2026-01-01T00:00:00Z\n---\n\n-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYDATA\n-----END OPENSSH PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["python3", "/opt/op/publish.py", "--src", str(site_copy), "--out", str(tpath / "out"), "--sde", "1767225600"],
        capture_output=True, text=True,
    )
    print(proc.returncode)
"""
            out = t.dexec("op-build", ["python3", "-c", script], timeout=60).decode("utf-8").strip()
            rc = int(out.splitlines()[-1])
            return {
                "drill": "month_4_leakcheck_regression",
                "planted_secret_exit_code": rc,
                "refused_as_expected": rc == 2,
                "ok": rc == 2,
            }
        # In prod mode, test locally against pocblog.leakcheck directly.
        from pocblog.leakcheck import find_secrets

        with tempfile.TemporaryDirectory(prefix="drill4-") as tmp:
            p = Path(tmp) / "leak-drill.md"
            p.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----\n", encoding="utf-8")
            findings = find_secrets(Path(tmp))
            ok = len(findings) >= 1
            return {
                "drill": "month_4_leakcheck_regression",
                "findings_count": len(findings),
                "ok": ok,
            }

    raise ValueError(f"month must be 1, 2, 3, or 4 (got {month})")


def watch_balancer(
    t: Transport,
    *,
    admin_timeout_s: float | None = None,
    republish_timeout_s: float | None = None,
    auto_calibrate: bool = False,
    auto_latch: bool = False,
    duration_s: float = 0.0,
    interval_s: float = 15.0,
    notify_cmd: str | None = None,
) -> int:
    """Continuous balancer watchdog with boot_id + intro-ownership checks and human-confirm default (H9)."""
    balancer = t.active_balancer()
    master_addr = resolve_master_address(t)
    adm_timeout = admin_timeout_s if admin_timeout_s is not None else float(t.admin_timeout_s)

    def _safe_fetch_master(tout: float) -> dict[str, Any]:
        try:
            return fetch_master_descriptor(t, master_addr, timeout_s=tout)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    if auto_calibrate or republish_timeout_s is None:
        obs_times: list[float] = []
        highest: int | None = None
        deadline = time.monotonic() + max(180.0, interval_s * 20)
        while time.monotonic() < deadline and len(obs_times) < 4:
            desc = _safe_fetch_master(12.0)
            rev = desc.get("revision_counter")
            if desc.get("ok") and isinstance(rev, int) and (highest is None or rev > highest):
                highest = rev
                obs_times.append(time.monotonic())
            time.sleep(min(5.0, interval_s))
        if len(obs_times) >= 3:
            intervals = [obs_times[i] - obs_times[i - 1] for i in range(2, len(obs_times))]
            rep_timeout = max(90.0, round(3.0 * statistics.median(intervals)))
        else:
            rep_timeout = republish_timeout_s if republish_timeout_s is not None else 180.0
    else:
        rep_timeout = republish_timeout_s

    t0 = time.monotonic()
    last_admin_ok = t0
    last_repub_ok = t0
    highest_rev: int | None = None
    # C9-L1: persist initial_boot_id across watchdog restarts so restarts cannot hide a reboot.
    initial_boot_id: str | None = _read_state_str(t, f"balancer_boot_id_{balancer}") or None
    rogue_intro_streak = 0

    while True:
        tick = time.monotonic()
        reason: str | None = None
        # H9: check whether an operator-initiated planned reboot window is currently active.
        planned_raw = _read_state_str(t, "planned_reboot")
        in_planned_reboot = False
        if planned_raw:
            try:
                in_planned_reboot = 0 <= (time.time() - float(planned_raw)) <= PLANNED_REBOOT_WINDOW_S
            except ValueError:
                in_planned_reboot = False

        try:
            boot_id = (
                t.ssh(
                    balancer,
                    "get-boot-id",
                    timeout=min(15.0, max(6.0, interval_s * 0.7)),
                )
                .decode("utf-8", errors="replace")
                .strip()
            )
            last_admin_ok = time.monotonic()
            if boot_id:
                if initial_boot_id is None or in_planned_reboot:
                    initial_boot_id = boot_id
                    t.write_admin_file(f"state/balancer_boot_id_{balancer}", (boot_id + "\n").encode("utf-8"))
                elif boot_id != initial_boot_id:
                    reason = "LOSS: unexpected balancer reboot detected (boot_id changed)"
        except subprocess.SubprocessError:
            pass

        desc = _safe_fetch_master(min(15.0, max(6.0, interval_s * 0.7)))
        now = time.monotonic()
        rev = desc.get("revision_counter")
        if desc.get("ok") and isinstance(rev, int):
            if highest_rev is None:
                highest_rev = rev
            elif rev > highest_rev:
                highest_rev = rev
                last_repub_ok = now

        # H9: verify master descriptor intro points belong to known fronts (detect master-key hijack).
        desc_intros = set(desc.get("intro_keys", [])) if desc.get("ok") else set()
        if desc_intros and reason is None and not in_planned_reboot:
            known: set[str] = set()
            for f in t.fronts():
                try:
                    raw = t.ssh(f, "status", timeout=15)
                    st = json.loads(raw.decode("utf-8")).get("health", {})
                    known.update(str(k) for k in st.get("own_intro_points", []) if k)
                    known.update(str(k) for k in st.get("recent_intro_points", []) if k)
                except Exception:
                    continue
            if known and not desc_intros.issubset(known):
                rogue_intro_streak += 1
                if rogue_intro_streak >= 2:
                    reason = "LOSS: master descriptor contains unknown intro points (possible hijack)"
            else:
                rogue_intro_streak = 0

        now = time.monotonic()
        if reason is None and not in_planned_reboot:
            if (now - last_admin_ok) >= adm_timeout:
                reason = f"LOSS: admin unreachable {int(round(adm_timeout))}s"
            elif (now - last_repub_ok) >= rep_timeout:
                reason = f"LOSS: master descriptor not republished in {int(round(rep_timeout))}s"

        if reason is not None:
            if auto_latch:
                t.write_admin_file("state/balancer_status", b"compromised\n", mode=0o644)
            else:
                reason += " (not auto-latched; verify local Tor bridges then run 'blogctl latch' and 'blogctl move-address --confirmed --target <new-balancer>')"
            print(reason, flush=True)
            if notify_cmd:
                run_cmd(["sh", "-c", notify_cmd], input=(reason + "\n").encode("utf-8"), check=False, timeout=30)
            return 3

        if duration_s > 0 and (now - t0) >= duration_s:
            print(
                json.dumps(
                    {
                        "status": "healthy",
                        "balancer": balancer,
                        "master": master_addr,
                        "republish_timeout_s": rep_timeout,
                        "highest_revision_counter": highest_rev,
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            return 0

        sleep_s = max(0.0, (tick + interval_s) - time.monotonic())
        if sleep_s > 0:
            time.sleep(sleep_s)
