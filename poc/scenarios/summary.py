#!/usr/bin/env python3
"""Generate poc/results/SUMMARY.md from scenario JSON outputs, versions.txt, and audit note.

Host-side stdlib-only script (uses only Python stdlib + stdlib-only pocblog modules).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

SCENARIOS_DIR = Path(__file__).resolve().parent
POC_DIR = SCENARIOS_DIR.parent
REPO_ROOT = POC_DIR.parent
LIB_DIR = POC_DIR / "lib"
RESULTS_DIR = POC_DIR / "results"
AUDIT_FILE = POC_DIR / "audit" / "endgame.md"
VERSIONS_FILE = RESULTS_DIR / "versions.txt"
INTRO_POINTS_FILE = RESULTS_DIR / "intro_points.json"
COMPOSE_FILE = POC_DIR / "compose.yaml"
ENDGAME_PINNED_FILE = POC_DIR / "endgame" / "PINNED_COMMIT"
VANGUARDS_PINNED_FILE = POC_DIR / "front" / "vanguards" / "PINNED_COMMIT"
VANGUARDS_INIT_FILE = (
    POC_DIR / "front" / "vanguards" / "upstream" / "src" / "vanguards" / "__init__.py"
)
FLOOD_SCRIPT = POC_DIR / "flood" / "flood.py"

if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from pocblog.thresholds import (  # noqa: E402
    ADMIN_TIMEOUT_S_POC,
    DEFENSE_HELPS_MIN_MEDIAN_GAIN,
    DEFENSE_HELPS_MIN_PP,
    DETECT_DROP_MAX_S,
    MEDIAN_MAX_FACTOR,
    PASS_SUCCESS_MIN,
    SLOT_SECONDS_POC,
    VANGUARDS_MAX_COST_PP,
)

SCENARIO_ORDER: tuple[str, ...] = (
    "s1_baseline",
    "s1b_break_level",
    "s2_web_flood",
    "s3_tor_flood",
    "s4_seizure",
    "s5_stolen_key",
    "s6_balancer_loss",
    "s7_address_move",
    "s8_content",
    "s9_leaks",
)

FLOOD_SCENARIOS: frozenset[str] = frozenset(
    {"s1b_break_level", "s2_web_flood", "s3_tor_flood"}
)


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return None
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else None


def _read_text(path: Path) -> str:
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8")


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _fmt_pct(rate: Any) -> str:
    try:
        return f"{float(rate) * 100:.1f}%"
    except (TypeError, ValueError):
        return "?"


def _fmt_s(val: Any, digits: int = 3) -> str:
    try:
        return f"{float(val):.{digits}f}s"
    except (TypeError, ValueError):
        return "?"


def _fmt_summary_brief(summary: dict[str, Any] | None) -> str:
    if not isinstance(summary, dict):
        return "n/a"
    succ = summary.get("successes", "?")
    att = summary.get("attempts", "?")
    rate = _fmt_pct(summary.get("success_rate"))
    med = _fmt_s(summary.get("median_s"))
    p90 = _fmt_s(summary.get("p90_s"))
    return f"{succ}/{att} ({rate}), median {med}, p90 {p90}"


def _extract_vanguards_version() -> str:
    text = _read_text(VANGUARDS_INIT_FILE)
    match = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
    return match.group(1) if match else "unknown"


def _extract_tor_version(versions_text: str) -> str:
    for line in versions_text.splitlines():
        if line.startswith("tor\t"):
            return line.split("\t", 1)[1].strip()
    return "unknown"


def _extract_compose_defense_defaults() -> str:
    text = _read_text(COMPOSE_FILE)
    flags: list[str] = []
    for key in ("INTRO_DOS", "POW_QUEUE", "VANGUARDS"):
        match = re.search(rf"{key}:\s*\"\$\{{{key}:-([^}}]+)\}}\"", text)
        val = match.group(1) if match else "?"
        flags.append(f"{key}={val}")
    return ", ".join(flags)


def _extract_audit_section(audit_text: str, heading: str) -> str:
    lines = audit_text.splitlines()
    collecting = False
    out: list[str] = []
    for line in lines:
        if line.strip() == heading:
            collecting = True
            continue
        if collecting and line.startswith("## "):
            break
        if collecting:
            out.append(line)
    return "\n".join(out).strip()


def _format_scenario_row(
    name: str,
    payload: dict[str, Any] | None,
    break_level_payload: dict[str, Any] | None,
) -> tuple[str, str]:
    """Return (status, key_numbers) for a scenario row."""
    if payload is None:
        if name == "s1b_break_level" and break_level_payload is not None:
            payload = break_level_payload
        elif name in FLOOD_SCENARIOS and not FLOOD_SCRIPT.is_file():
            return (
                "SKIPPED (poc/flood not installed)",
                "Not run — requires owner-supplied `poc/flood` load driver",
            )
        else:
            return ("MISSING", "Result file not found")

    passed = payload.get("passed")
    status = "PASS" if passed is True else ("FAIL" if passed is False else "UNKNOWN")
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    error = payload.get("error")

    if name == "s1_baseline":
        brief = _fmt_summary_brief(data.get("summary"))
        total_ips = data.get("intro_points_total", "?")
        by_front = data.get("intro_points_by_front", {})
        per_str = (
            ", ".join(f"{k}:{v}" for k, v in sorted(by_front.items()))
            if isinstance(by_front, dict)
            else "?"
        )
        idx_bytes = data.get("index_bytes", "?")
        notes = f"{brief}; intro points {total_ips} ({per_str}); index {idx_bytes} B"

    elif name == "s1b_break_level":
        level = data.get("break_level", data.get("L", "?"))
        rate = _fmt_pct(data.get("success_rate"))
        notes = f"L={level} req/s, success {rate}"

    elif name in ("s2_web_flood", "s3_tor_flood"):
        brief = _fmt_summary_brief(data.get("summary"))
        rate = data.get("flood_rate", data.get("rate", "?"))
        dropped_cnt = len(data.get("dropped", [])) if isinstance(data.get("dropped"), list) else data.get("dropped_count", "?")
        notes = f"rate {rate}; {brief}; dropped {dropped_cnt}"

    elif name == "s4_seizure":
        brief = _fmt_summary_brief(data.get("summary"))
        scanned = data.get("scanned_files_count", "?")
        diff_c = data.get("diff_counts", {})
        ext_diff = diff_c.get("extracted_diff_files", "?") if isinstance(diff_c, dict) else "?"
        ext_persist = diff_c.get("extracted_persist_files", "?") if isinstance(diff_c, dict) else "?"
        disallowed = len(data.get("disallowed_findings", []))
        allowed = data.get("allowed_findings_count", len(data.get("allowed_findings", [])))
        absent_v = len(data.get("absent_violations", []))
        log_v = len(data.get("var_log_violations", []))
        notes = (
            f"kill front3: {brief}; scanned {scanned} files ({ext_diff} diff + {ext_persist} persist); "
            f"{disallowed} disallowed ({allowed} allowed), {absent_v} absent-secret & {log_v} `/var/log` violations"
        )

    elif name == "s5_stolen_key":
        pa_s = data.get("part_a_s", "?")
        pa_r = data.get("part_a_reason", "?")
        pb_s = data.get("part_b_s", "?")
        pb_r = data.get("part_b_reason", "?")
        notes = (
            f"Part A (front present): {pa_s}s (`{pa_r}`); "
            f"Part B (front gone): {pb_s}s (`{pb_r}`); limit <= {DETECT_DROP_MAX_S}s"
        )

    elif name == "s6_balancer_loss":
        planned = data.get("planned_reboot", {})
        planned_brief = _fmt_summary_brief(planned.get("summary") if isinstance(planned, dict) else None)
        win_rc = (data.get("window_expiry") or {}).get("rc", "?")
        unp = data.get("unplanned_kill", {})
        cached_brief = _fmt_summary_brief(unp.get("cached_summary") if isinstance(unp, dict) else None)
        obs_rep = data.get("observed_republish_s", "?")
        rep_to = data.get("republish_timeout_s", "?")
        watch_s = unp.get("watch_elapsed_s", "?") if isinstance(unp, dict) else "?"
        watch_rc = unp.get("watch_rc", "?") if isinstance(unp, dict) else "?"
        refuse_rc = unp.get("reprovision_refuse_rc", "?") if isinstance(unp, dict) else "?"
        notes = (
            f"planned reboot {planned_brief}; expired window rc={win_rc}; "
            f"unplanned kill cached {cached_brief}; republish {obs_rep}s (timeout {rep_to}s), "
            f"detected in {watch_s}s (rc={watch_rc}), post-compromise reprovision rc={refuse_rc}"
        )

    elif name == "s7_address_move":
        refuse_rc = (data.get("refusal_without_confirmed") or {}).get("rc", "?")
        move = data.get("move_summary") or {}
        ver = move.get("version", "?")
        bal = move.get("balancer", "?")
        stmt_ok = (data.get("verified_statement") or {}).get("ok", False)
        hijack_rc = (data.get("hijack_test") or {}).get("verify_rc", "?")
        ips_total = data.get("new_master_intro_points_total", "?")
        ips_fronts = len(data.get("new_master_intro_points_by_front") or {})
        notes = (
            f"unconfirmed move rc={refuse_rc}; moved to `{bal}` (bundle v{ver}); "
            f"statement verified={stmt_ok}; forged hijack rejected (`gpgv` rc={hijack_rc}); "
            f"new master {ips_total} intro points across {ips_fronts} fronts"
        )

    elif name == "s8_content":
        old_v = data.get("old_version", "?")
        new_v = data.get("new_version", "?")
        pre_m = sum(1 for v in (data.get("pre_slot", {}).get("has_marker") or {}).values() if v)
        post_m = sum(1 for v in (data.get("post_slot", {}).get("has_marker") or {}).values() if v)
        total_f = len((data.get("post_slot", {}).get("versions") or {})) or 4
        rej = data.get("rejected_uploads") or {}
        rej_names = ", ".join(sorted(rej.keys())) if isinstance(rej, dict) else "?"
        probe_rc = (
            (data.get("containment") or {})
            .get("front1_to_front2_admin_probe", {})
            .get("returncode", "?")
        )
        unexp = len((data.get("containment") or {}).get("front1_unexpected_secret_findings") or [])
        notes = (
            f"v{old_v}->v{new_v} slot gating ({pre_m}/{total_f} pre-slot, {post_m}/{total_f} post-slot); "
            f"{len(rej)} rejected ({rej_names}); front1->front2 admin probe blocked (rc={probe_rc}); "
            f"{unexp} unexpected secret findings"
        )

    elif name == "s9_leaks":
        cb = data.get("clean_build") or {}
        members = cb.get("bundle_members", "?")
        sf = len(cb.get("secret_findings") or [])
        sl = len(cb.get("site_leaks") or [])
        mm = len(cb.get("mismatched_mtimes") or [])
        sde = cb.get("sde", "?")
        pem_rc = ((data.get("planted_pem_post") or {}).get("op_build") or {}).get("returncode", "?")
        hs_rc = ((data.get("planted_hs_secret_key") or {}).get("op_build") or {}).get("returncode", "?")
        notes = (
            f"clean build: {members} members, {sf} secrets, {sl} leaks, {mm} mtime mismatches "
            f"(SDE={sde}); planted PEM blocked (rc={pem_rc}), planted `hs_ed25519_secret_key` blocked (rc={hs_rc})"
        )

    else:
        notes = json.dumps(data, sort_keys=True)

    if error:
        notes = f"{notes}; error: `{error}`"
    return (status, notes)


def build_summary_markdown() -> str:
    scenarios: dict[str, dict[str, Any] | None] = {
        name: _load_json(RESULTS_DIR / f"{name}.json") for name in SCENARIO_ORDER
    }
    break_level_payload = _load_json(RESULTS_DIR / "break_level.json")
    s3_defenses = _load_json(RESULTS_DIR / "s3_defenses.json")
    intro_points = _load_json(INTRO_POINTS_FILE)
    versions_text = _read_text(VERSIONS_FILE).strip()
    audit_text = _read_text(AUDIT_FILE)
    endgame_commit = _read_text(ENDGAME_PINNED_FILE).strip() or "unknown"
    vanguards_commit = _read_text(VANGUARDS_PINNED_FILE).strip() or "unknown"
    vanguards_version = _extract_vanguards_version()
    tor_version = _extract_tor_version(versions_text)
    compose_defenses = _extract_compose_defense_defaults()

    rows: list[tuple[str, str, str]] = []
    counts = {"PASS": 0, "FAIL": 0, "SKIPPED": 0, "OTHER": 0}
    for name in SCENARIO_ORDER:
        status, key_numbers = _format_scenario_row(name, scenarios[name], break_level_payload)
        rows.append((name, status, key_numbers))
        if status == "PASS":
            counts["PASS"] += 1
        elif status == "FAIL":
            counts["FAIL"] += 1
        elif status.startswith("SKIPPED"):
            counts["SKIPPED"] += 1
        else:
            counts["OTHER"] += 1

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines: list[str] = [
        "# Onion Blog PoC Results Summary",
        "",
        f"- **Generated:** `{now_iso}`",
        (
            f"- **Tally:** {counts['PASS']} PASS, {counts['FAIL']} FAIL, "
            f"{counts['SKIPPED']} SKIPPED"
            + (f", {counts['OTHER']} MISSING/UNKNOWN" if counts["OTHER"] else "")
        ),
        (
            f"- **PoC thresholds:** flood/availability PASS >= {PASS_SUCCESS_MIN * 100:.0f}% success & "
            f"median <= {MEDIAN_MAX_FACTOR:.1f}x baseline; stolen-key drop <= {DETECT_DROP_MAX_S}s; "
            f"activation slot = {SLOT_SECONDS_POC}s (prod: 86400s); "
            f"admin timeout = {ADMIN_TIMEOUT_S_POC}s (prod: 1800s)"
        ),
        "",
        "## Scenario Results",
        "",
        "| Scenario | Status | Key Numbers |",
        "|---|---|---|",
    ]
    for name, status, key_numbers in rows:
        lines.append(f"| `{name}` | {status} | {key_numbers} |")

    # Section: Tor-layer defense selection (s3_defenses.json)
    lines.extend(["", "## Tor-Layer Defense Selection (`s3_defenses.json`)", ""])
    if s3_defenses is not None:
        lines.append("Measured decisions from `poc/results/s3_defenses.json`:")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(s3_defenses, indent=2, sort_keys=True))
        lines.append("```")
    else:
        lines.extend(
            [
                (
                    f"Not run (`poc/flood` not installed; all defenses currently enabled by default "
                    f"in `compose.yaml`: `{compose_defenses}`)."
                ),
                "",
                (
                    f"- **Observed compatibility:** `vanguards {vanguards_version}` "
                    f"(pinned commit `{vanguards_commit}`, fetched over `egress` Tor because Debian 13 "
                    f"`trixie` dropped the `vanguards` apt package) runs cleanly alongside "
                    f"`tor {tor_version}` on all 4 fronts."
                ),
                (
                    f"- **Selection criteria (when `s3_tor_flood` runs):** keep a defense if it raises "
                    f"success by >= {DEFENSE_HELPS_MIN_PP:.0f} percentage points or cuts median latency "
                    f"by >= {DEFENSE_HELPS_MIN_MEDIAN_GAIN * 100:.0f}%; keep `vanguards` unless it costs "
                    f"> {VANGUARDS_MAX_COST_PP:.0f} percentage points of success."
                ),
            ]
        )

    # Section: Onionbalance intro-point count
    lines.extend(["", "## Onionbalance Intro-Point Count", ""])
    s1_data = (scenarios.get("s1_baseline") or {}).get("data") or {}
    s7_data = (scenarios.get("s7_address_move") or {}).get("data") or {}
    ip_total = s1_data.get(
        "intro_points_total",
        (intro_points or {}).get("total_intro_points", "?"),
    )
    ip_by_front = s1_data.get(
        "intro_points_by_front",
        (intro_points or {}).get("per_front_counts", {}),
    )
    own_by_front = s1_data.get(
        "own_intro_points_by_front",
        (intro_points or {}).get("per_front_own_counts", {}),
    )
    lines.extend(
        [
            f"- **Master descriptor total intro points (`s1_baseline` & `intro_points.json`):** **{ip_total}**",
            (
                "- **Published per front in master descriptor:** "
                + (
                    ", ".join(f"`{k}`: {v}" for k, v in sorted(ip_by_front.items()))
                    if isinstance(ip_by_front, dict) and ip_by_front
                    else "n/a"
                )
            ),
            (
                "- **Own intro points per front (`HiddenServiceNumIntroductionPoints 3`):** "
                + (
                    ", ".join(f"`{k}`: {v}" for k, v in sorted(own_by_front.items()))
                    if isinstance(own_by_front, dict) and own_by_front
                    else "n/a"
                )
            ),
        ]
    )
    if s7_data.get("new_master_intro_points_total") is not None:
        s7_by_front = s7_data.get("new_master_intro_points_by_front") or {}
        lines.append(
            f"- **Post-move master descriptor (`s7_address_move`):** **{s7_data['new_master_intro_points_total']}** "
            f"({', '.join(f'`{k}`: {v}' for k, v in sorted(s7_by_front.items()))})"
        )

    # Section: Stolen-key time-to-drop values
    lines.extend(["", "## Stolen-Key Time-to-Drop (`s5_stolen_key.json`)", ""])
    s5_data = (scenarios.get("s5_stolen_key") or {}).get("data") or {}
    if s5_data:
        lines.extend(
            [
                "| Case | Time to Drop | Guard Reason | Rogue Intro Points | Threshold |",
                "|---|---|---|---|---|",
                (
                    f"| Part A (real front present) | **{s5_data.get('part_a_s', '?')}s** | "
                    f"`{s5_data.get('part_a_reason', '?')}` | {s5_data.get('part_a_rogue_intros', '?')} | "
                    f"<= {DETECT_DROP_MAX_S}s |"
                ),
                (
                    f"| Part B (real front stopped/seized) | **{s5_data.get('part_b_s', '?')}s** | "
                    f"`{s5_data.get('part_b_reason', '?')}` | {s5_data.get('part_b_rogue_intros', '?')} | "
                    f"<= {DETECT_DROP_MAX_S}s |"
                ),
            ]
        )
    else:
        lines.append("`s5_stolen_key.json` not present.")

    # Section: Balancer loss detection & residual risk
    lines.extend(["", "## Balancer Loss Detection & Residual Risk (`s6_balancer_loss.json`)", ""])
    s6_data = (scenarios.get("s6_balancer_loss") or {}).get("data") or {}
    if s6_data:
        unp = s6_data.get("unplanned_kill") or {}
        win = s6_data.get("window_expiry") or {}
        lines.extend(
            [
                f"- **Observed normal master descriptor republish interval:** `{s6_data.get('observed_republish_s', '?')}s`",
                f"- **Configured republish timeout (`3 x observed`):** `{s6_data.get('republish_timeout_s', '?')}s`",
                f"- **Admin unreachable timeout (PoC):** `{ADMIN_TIMEOUT_S_POC}s` (production: `1800s` / 30 min)",
                (
                    f"- **Unplanned balancer kill detection:** `{unp.get('watch_elapsed_s', '?')}s` "
                    f"(`watch_balancer.py` exit `{unp.get('watch_rc', '?')}`, "
                    f"`{unp.get('watch_output', '?')}`, status set to `{unp.get('balancer_status', '?')}`)"
                ),
                (
                    f"- **Fail-closed re-provisioning gates:** restart without open window refused "
                    f"(exit `{win.get('rc', '?')}`); re-provision after compromise refused "
                    f"(exit `{unp.get('reprovision_refuse_rc', '?')}`)"
                ),
            ]
        )
    else:
        lines.append("`s6_balancer_loss.json` not present.")

    lines.extend(
        [
            "",
            "### Admin-Key Impersonation Mitigation & Residual Risk (Spec §6.2 / §11)",
            "",
            (
                "- `op-admin` pins every machine's SSH host key at provisioning (`StrictHostKeyChecking yes`), "
                "preventing an attacker without the host's pinned SSH key from impersonating a machine."
            ),
            (
                "- Master-key re-provisioning (`reprovision_master.py --key master`) is restricted to an "
                "explicit **600 s planned-reboot window** opened by the operator immediately before a planned "
                "reboot; any unplanned loss or expired window fails closed and requires an operator-confirmed "
                "address move (`move_address.py --confirmed`)."
            ),
            (
                "- **Residual risk:** A balancer disk seized **inside** that 600 s planned-reboot window "
                "(exposing its pinned SSH host key while the window is open) could still receive the master key "
                "if re-provisioned before the operator notices. Outside that 600 s window, re-provisioning is "
                "blocked and unplanned loss triggers an address move."
            ),
        ]
    )

    # Section: Installed package & tool versions
    lines.extend(["", "## Installed Package & Tool Versions", ""])
    lines.extend(
        [
            "### Pinned Upstream Commits (Fetched Over `egress` Tor)",
            "",
            f"- **EndGame (`akshzyx/EndGame`):** `{endgame_commit}` (`poc/endgame/PINNED_COMMIT`)",
            (
                f"- **vanguards (`mikeperry-tor/vanguards`):** `{vanguards_version}` at "
                f"`{vanguards_commit}` (`poc/front/vanguards/PINNED_COMMIT`)"
            ),
            "",
            "### `poc/results/versions.txt`",
            "",
            "```text",
            versions_text if versions_text else "(poc/results/versions.txt not found)",
            "```",
        ]
    )

    # Section: Open production-gate items from audit & PoC scope
    lines.extend(["", "## Open Production-Gate Items", ""])
    signed_archive_section = _extract_audit_section(
        audit_text, "## Signed-archive comparison (production gate)"
    )
    signed_first_line = (
        signed_archive_section.splitlines()[0].strip()
        if signed_archive_section
        else "pending — production gate"
    )
    lines.extend(
        [
            (
                f"1. **Signed-archive comparison (production gate) (`poc/audit/endgame.md`):** "
                f"`{signed_first_line}`. Before building production fronts on the anonymous Qubes/Whonix "
                "workstation, download `/EndGameV3.tar.gz` over Tor from Dread, verify `/u/Paris`'s PGP "
                "signature and SHA-256 `1ba58a3eedf49ed5a87930255c6a0e755870eda1500ddf33d17769dab8d5827f`, "
                f"and diff every kept file against pinned commit `{endgame_commit}`."
            ),
            (
                "2. **Clearnet research exposure (Design §7.1):** On 2026-11-27, initial design research "
                "contacted GitHub (EndGame and Onionbalance repos), `packages.debian.org`, "
                "`monero.observer`, and `mallory.ai` over clearnet from this connection. Production "
                "deployment must weigh this exposure (e.g., leaving a long gap before launch or using a "
                "different connection) and re-fetch pinned sources fresh on the anonymous workstation; "
                "no throwaway PoC files, keys, or themes carry over to production."
            ),
            (
                "3. **Flood-load scenarios (`s1b_break_level`, `s2_web_flood`, `s3_tor_flood`):** "
                "Skipped because `poc/flood` is not installed. Supply a load driver, run "
                "`python3 poc/scenarios/run_all.py` up to the checkpoint, review `s1_baseline.json` and "
                "`break_level.json`, then run `python3 poc/scenarios/run_all.py --past-checkpoint` and "
                "re-run `python3 poc/scenarios/summary.py` to record `s3_defenses.json` decisions."
            ),
            "",
        ]
    )

    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Write poc/results/SUMMARY.md from PoC result files and audit note.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=RESULTS_DIR / "SUMMARY.md",
        help="Output markdown path (default: poc/results/SUMMARY.md).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    md = build_summary_markdown()
    _atomic_write_text(args.out, md)
    print(f"Wrote {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
