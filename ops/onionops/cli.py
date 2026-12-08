"""Unified `blogctl` CLI for Onion Blog deployment & Day-2 maintenance."""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

from onionops.bootstrap import build_bootstrap_bundle
from onionops.cloudinit import generate_cloud_init
from onionops.fleet import (
    _node_burned_kwargs,
    _normalize_hk_short,
    assert_is_balancer,
    assert_not_burned,
    burn_node,
    enroll_machine,
    fleet_status,
    front_quorum,
    latch_compromised,
    publish_site,
    reboot_balancer,
    register_fronts,
    rekey_fronts_staggered,
    renew_statement,
    rolling_upgrade,
    rotate_health_auth,
    run_drill,
    scaffold_new_post,
    verify_integrity,
    watch_balancer,
)
from onionops.qubes import generate_qubes_kit
from onionops.reconcile import FleetSpec, apply_fleet, diff_fleet, export_fleet_spec, prune_node_from_admin
from onionops.transport import (
    POC_COMPOSE,
    POC_DIR,
    POC_LIVE_COMPOSE,
    POC_LIVE_DIR,
    PoCTransport,
    ProdConfig,
    ProdTransport,
    Transport,
    run_cmd,
    wait_until,
)
from onionops.verify_endgame import EXPECTED_ARCHIVE_SHA256, verify_endgame_archive

DEFAULT_PROD_CONFIG = Path.home() / ".onionblog" / "config.json"


def _make_transport(args: argparse.Namespace) -> Transport:
    mode = getattr(args, "mode", "auto")
    cfg_path: Path | None = getattr(args, "config", None)

    if mode == "poc":
        return PoCTransport(compose_file=POC_COMPOSE, mode_name="poc")
    if mode == "live":
        return PoCTransport(compose_file=POC_LIVE_COMPOSE, mode_name="live")
    if mode == "prod":
        resolved = cfg_path or DEFAULT_PROD_CONFIG
        if not resolved.is_file():
            raise SystemExit(
                f"production config not found at {resolved}. "
                "Generate one with `ops/blogctl qubes-setup --out <dir>` or pass `--config <path>`."
            )
        return ProdTransport(ProdConfig.from_file(resolved))

    # auto: prefer explicit --config if given, else PoC if poc/compose.yaml exists, else prod default.
    if cfg_path is not None:
        return ProdTransport(ProdConfig.from_file(cfg_path))
    if POC_COMPOSE.is_file():
        return PoCTransport()
    if DEFAULT_PROD_CONFIG.is_file():
        return ProdTransport(ProdConfig.from_file(DEFAULT_PROD_CONFIG))
    raise SystemExit("could not auto-detect mode; pass --mode poc or --mode prod --config <path>")


_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")


def _safe_term(val: Any) -> str:
    """Strip ANSI escape sequences, C0/C1 controls (Cc), and bidi/format chars (Cf) (C8-L2 / C9-L4)."""
    s = _ANSI_RE.sub("", str(val))
    return "".join(ch for ch in s if unicodedata.category(ch) not in {"Cc", "Cf"})


def _print_status_human(data: dict[str, Any]) -> None:
    banner = "HEALTHY" if data["overall_ok"] else "ATTENTION NEEDED"
    print(f"Onion Blog Fleet Status [{_safe_term(data['mode'])}] — {banner} ({_safe_term(data['checked_at'])})")
    print(f"  Master onion : {_safe_term(data['master_address'] or '(unprovisioned)')}")
    if data.get("front_master_mismatches"):
        print(f"  MASTER MISMATCH: {_safe_term(data['front_master_mismatches'])}")
    md = data["master_descriptor"]
    if md.get("ok"):
        per_f = ", ".join(f"{_safe_term(k)}:{_safe_term(v)}" for k, v in sorted(md.get("per_front_published", {}).items()))
        print(
            f"  Master desc  : OK (rev={_safe_term(md.get('revision_counter'))}, intro_points={_safe_term(md.get('intro_count'))}; {per_f})"
        )
    else:
        print(f"  Master desc  : FAIL ({_safe_term(md.get('error'))})")

    bal = data["balancer"]
    dropped = bal.get("dropped", [])
    gh = bal.get("guard_health", {})
    gh_str = ", ".join(f"{_safe_term(k)}:{_safe_term(v)}" for k, v in sorted(gh.items())) if gh else "no_samples"
    print(
        f"  Balancer     : {_safe_term(bal.get('name'))} | reachable={bal.get('reachable')} | "
        f"state={_safe_term(bal.get('state_flag'))} | master_key={bal.get('master_key_loaded')} | "
        f"dropped={len(dropped)} | guard_health=[{gh_str}]"
    )
    if dropped:
        print(f"                 DROPPED FRONTS: {_safe_term(dropped)}")

    print(f"  Fronts       : {data['healthy_fronts']}/{data['total_fronts']} selfcheck=ok | versions={_safe_term(data['bundle_versions'])}")
    for name, info in sorted(data["fronts"].items()):
        sname = _safe_term(name)
        if not info.get("reachable"):
            print(f"    - {sname:8s} UNREACHABLE ({_safe_term(info.get('error'))})")
            continue
        h = info.get("health", {})
        inst = _safe_term(info.get("instance_hostname", ""))
        short_inst = f"{inst[:16]}...onion" if len(inst) > 22 else inst
        print(
            f"    - {sname:8s} selfcheck={_safe_term(h.get('selfcheck', '?')):8s} "
            f"v={_safe_term(h.get('bundle_version', '?'))} "
            f"own_intros={len(h.get('own_intro_points', []))} "
            f"tmpfs={_safe_term(info.get('tmpfs_used_mb', '?'))}MB "
            f"inst={short_inst}"
        )


def _cmd_up(args: argparse.Namespace) -> int:
    """One-command PoC bring-up (`--mode poc` private tornet or `--mode live` real public Tor via bridges)."""
    if args.mode == "live":
        if not POC_LIVE_COMPOSE.is_file():
            print("poc-live/compose.yaml not found.", file=sys.stderr)
            return 2
        prov_cmd = [sys.executable, str(POC_LIVE_DIR / "provision_live.py")]
        if args.reset:
            prov_cmd.append("--reset")
        print("==> [1/5] Provisioning live public-Tor cluster (bridge-only)...", flush=True)
        import subprocess as _sp
        _sp.run(prov_cmd, check=True, timeout=900)

        t = PoCTransport(compose_file=POC_LIVE_COMPOSE, mode_name="live")
        print("==> [2/5] Loading throwaway master key into balancer tmpfs...", flush=True)
        key_bytes = t.vault_export_key("master")
        t.ssh("balancer", "push-master-key", input=key_bytes, timeout=60)
        t.delete_admin_file("state/planned_reboot")

        print("==> [3/5] Registering all 4 fronts on balancer & starting Onionbalance...", flush=True)
        register_fronts(t, balancer="balancer")

        cur_v = fleet_status(t).get("bundle_versions", [])
        if not cur_v or max(cur_v) == 0:
            print("==> [4/5] Publishing initial bundle v1...", flush=True)
            pub = publish_site(t, version=1)
            print(f"    Uploaded v1 ({pub['bundle_bytes']} B); activates at {pub['activates_at_utc']}", flush=True)
        else:
            print(f"==> [4/5] Site already at bundle version {max(cur_v)}; skipping v1 publish.", flush=True)

        print("==> [5/5] Waiting for real public-Tor Master Descriptor publication...", flush=True)
        st = fleet_status(t)
        if not st["master_descriptor"].get("ok"):
            def desc_published() -> bool:
                nonlocal st
                st = fleet_status(t)
                return bool(st["master_descriptor"].get("ok")) and int(st["master_descriptor"].get("intro_count", 0)) >= 1
            wait_until(desc_published, timeout_s=240.0, interval_s=15.0)
        _print_status_human(st)
        if st.get("master_address"):
            print(f"\nLive throwaway Tor URL (open in Tor Browser): http://{st['master_address']}/")
        return 0

    if not POC_COMPOSE.is_file():
        print("`up` is for the local Docker PoC; for production use `bootstrap-bundle` and `enroll`.", file=sys.stderr)
        return 2
    if args.build:
        run_cmd(["bash", str(POC_DIR / "bin" / "build.sh")], timeout=1800)

    prov_cmd = [sys.executable, str(POC_DIR / "runbooks" / "provision.py")]
    if args.reset:
        prov_cmd.append("--reset")
    print("==> [1/5] Provisioning PoC cluster...", flush=True)
    run_cmd(prov_cmd, timeout=600)

    print("==> [2/5] Loading master key into balancer tmpfs...", flush=True)
    run_cmd(
        [sys.executable, str(POC_DIR / "runbooks" / "reprovision_master.py"), "--key", "master", "--target", "balancer"],
        timeout=300,
    )

    print("==> [3/5] Registering all 4 fronts on balancer...", flush=True)
    run_cmd([sys.executable, str(POC_DIR / "runbooks" / "register_fronts.py")], timeout=300)

    t = PoCTransport()
    cur_v = fleet_status(t).get("bundle_versions", [])
    if not cur_v or max(cur_v) == 0:
        print("==> [4/5] Publishing initial bundle v1...", flush=True)
        pub = publish_site(t, version=1)
        print(f"    Uploaded v1 ({pub['bundle_bytes']} B); activates at {pub['activates_at_utc']}", flush=True)
    else:
        print(f"==> [4/5] Site already at bundle version {max(cur_v)}; skipping v1 publish.", flush=True)

    print("==> [5/5] Fleet status:", flush=True)
    _print_status_human(fleet_status(t))
    return 0


def _cmd_down(args: argparse.Namespace) -> int:
    if args.mode == "live":
        if not POC_LIVE_COMPOSE.is_file():
            print("poc-live/compose.yaml not found.", file=sys.stderr)
            return 2
        if args.all:
            cmd = ["docker", "compose", "-f", str(POC_LIVE_COMPOSE), "--profile", "move", "down", "-v"]
            run_cmd(cmd, timeout=180)
            print("Removed poc-live containers, network, and throwaway key volumes.")
        else:
            cmd = ["docker", "compose", "-f", str(POC_LIVE_COMPOSE), "--profile", "move", "stop"]
            run_cmd(cmd, timeout=180)
            print("Stopped poc-live containers.")
        return 0
    if not POC_COMPOSE.is_file():
        print("`down` only applies to the local Docker PoC.", file=sys.stderr)
        return 2
    if args.all:
        run_cmd(["docker", "compose", "-f", str(POC_COMPOSE), "--profile", "move", "--profile", "rogue", "--profile", "flood", "down"], timeout=180)
        print("Stopped all PoC containers (including tornet).")
    else:
        svcs = ["front1", "front2", "front3", "front4", "balancer", "balancer-b", "op-admin", "op-build", "op-sign", "op-vault", "reader", "rogue", "flood"]
        run_cmd(["docker", "compose", "-f", str(POC_COMPOSE), "--profile", "move", "--profile", "rogue", "--profile", "flood", "stop", *svcs], check=False, timeout=180)
        print("Stopped blog/operator containers (kept tornet running for fast restart).")
    return 0


def _cmd_test(args: argparse.Namespace) -> int:
    if not POC_COMPOSE.is_file():
        print("`test` only applies to the local Docker PoC.", file=sys.stderr)
        return 2
    print("==> Running unit tests (libtest, op-build, reader)...", flush=True)
    for svc, path in (("libtest", "/opt/pocblog/tests"), ("op-build", "/opt/op/tests"), ("reader", "/opt/reader/tests")):
        proc = run_cmd(["docker", "compose", "-f", str(POC_COMPOSE), "run", "--rm", svc, "pytest", "-q", path], timeout=180)
        print(f"  [{svc}] {proc.stdout.decode('utf-8', errors='replace').strip().splitlines()[-1]}")

    run_all = [sys.executable, str(POC_DIR / "scenarios" / "run_all.py")]
    if args.checks_only:
        run_all.append("--checks-only")
    elif args.past_checkpoint:
        run_all.append("--past-checkpoint")
    print(f"==> Running {' '.join(run_all[1:])}...", flush=True)
    proc = run_cmd(run_all, check=False, timeout=1800)
    sys.stdout.buffer.write(proc.stdout)
    if proc.stderr:
        sys.stderr.buffer.write(proc.stderr)
    return proc.returncode


def _cmd_move_address(args: argparse.Namespace) -> int:
    if not args.confirmed:
        print("Refusing address move without --confirmed.", file=sys.stderr)
        return 2
    t = _make_transport(args)
    if t.mode_name == "poc":
        proc = run_cmd([sys.executable, str(POC_DIR / "runbooks" / "move_address.py"), "--confirmed"], check=False, timeout=900)
        sys.stdout.buffer.write(proc.stdout)
        if proc.stderr:
            sys.stderr.buffer.write(proc.stderr)
        return proc.returncode

    # Production / live mode fail-closed, resumable address move (C1 + N3 + N9 + H12 + M-3 + L-3).
    import re as _re

    _onion_re = _re.compile(r"^[a-z2-7]{56}\.onion$")
    target = args.target
    if not _re.fullmatch(r"^[a-z][a-z0-9-]{0,31}$", target):
        print(f"invalid target balancer name: {target!r}", file=sys.stderr)
        return 2

    # L-10 / C11-M1 / C11-L2 / C11-I2: validate target enrollment, balancer role, burned status
    # (name + admin_onion + SSH host key), and non-equality with active_balancer BEFORE setting
    # the latch or touching state/move_target!
    inv_raw = t.read_admin_file("inventory.json")
    inv = json.loads(inv_raw.decode("utf-8")) if inv_raw else {}
    if not isinstance(inv, dict) or not isinstance(inv.get(target), dict) or not inv[target].get("admin_onion"):
        print(
            f"REFUSED: target balancer {target!r} is not enrolled in inventory.json. "
            f"Enroll {target!r} first (`blogctl enroll --name {target} --role balancer ...`) before running move-address.",
            file=sys.stderr,
        )
        return 2
    assert_is_balancer(t, target, require_enrolled=True)
    target_onion, target_hk = _node_burned_kwargs(t, target)
    assert_not_burned(t, target, admin_onion=target_onion, ssh_host_key=target_hk)

    # L-3: load existing move_state.json if resuming after an interrupted move so promote-backup never runs twice.
    ms_raw = t.read_admin_file("state/move_state.json")
    move_state: dict[str, Any] = json.loads(ms_raw.decode("utf-8")) if ms_raw else {}
    if move_state and move_state.get("target_balancer") != target:
        print(
            f"REFUSED: in-progress move targets {move_state.get('target_balancer')!r}, not {target!r}. "
            "Resume with the same --target.",
            file=sys.stderr,
        )
        return 2

    def _save_move_state(phase: str) -> None:
        move_state["phase"] = phase
        t.write_admin_file(
            "state/move_state.json",
            (json.dumps(move_state, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            mode=0o600,
        )

    phase_order = {"": 0, "latched": 1, "key_pushed": 2, "fronts_updated": 3, "promoted": 4, "published": 5}
    cur_phase = phase_order.get(str(move_state.get("phase", "")), 0)

    old_balancer = (
        t.active_balancer()
        if cur_phase < 1
        else str(move_state.get("old_balancer") or t.active_balancer())
    )
    if old_balancer == target:
        print(
            f"REFUSED: --target ({target!r}) must be a fresh replacement balancer, not the current active balancer.",
            file=sys.stderr,
        )
        return 2

    # C12-M1 / C12-L1: snapshot old balancer's identity BEFORE latching and refuse any target alias
    # sharing the old balancer's admin_onion or SSH host key.
    if cur_phase < 1:
        old_bal_onion, old_bal_hk = _node_burned_kwargs(t, old_balancer)
    else:
        old_bal_onion = str(move_state.get("old_balancer_onion") or "").strip().lower()
        old_bal_hk = str(move_state.get("old_balancer_ssh_host_key") or "").strip()
        if not old_bal_onion and not old_bal_hk:
            old_bal_onion, old_bal_hk = _node_burned_kwargs(t, old_balancer)

    if old_bal_onion and target_onion and target_onion == old_bal_onion:
        print(
            f"REFUSED: --target ({target!r}) shares admin_onion with active/seized balancer {old_balancer!r} (C12-L1).",
            file=sys.stderr,
        )
        return 2
    if old_bal_hk and target_hk and _normalize_hk_short(target_hk) == _normalize_hk_short(old_bal_hk):
        print(
            f"REFUSED: --target ({target!r}) shares SSH host key with active/seized balancer {old_balancer!r} (C12-L1).",
            file=sys.stderr,
        )
        return 2

    # N9 / M-3: latch compromised and record move_target ONLY AFTER all target checks pass,
    # and BEFORE mutating any fleet node.
    t.write_admin_file("state/balancer_status", b"compromised\n", mode=0o644)
    t.write_admin_file("state/move_target", (target + "\n").encode("ascii"), mode=0o600)
    t.delete_admin_file("state/planned_reboot")

    if cur_phase < 1:
        st = t.vault_status()
        old_master = str(st.get("master", "")).strip().lower()
        old_backup = str(st.get("backup", "")).strip().lower()
        if not _onion_re.fullmatch(old_master) or not _onion_re.fullmatch(old_backup) or old_master == old_backup:
            raise RuntimeError(f"vault returned invalid or duplicate master/backup addresses: {st!r}")
        move_state = {
            "old_balancer": old_balancer,
            "old_balancer_onion": old_bal_onion,
            "old_balancer_ssh_host_key": old_bal_hk,
            "target_balancer": target,
            "old_master": old_master,
            "new_master": old_backup,
            "new_backup": "",
            "degraded_fronts": [],
        }
        _save_move_state("latched")
        cur_phase = 1
    else:
        old_master = str(move_state["old_master"])
        old_backup = str(move_state["new_master"])

    # 1. Push backup key (or promoted master key if resuming after promote) to fresh target balancer.
    if cur_phase < 2:
        key_bytes = t.vault_export_key("backup")
        t.ssh(target, "push-master-key", input=key_bytes, timeout=60)
        _save_move_state("key_pushed")
        cur_phase = 2

    # 2. Update every reachable front's master_address, rotate health client-auth onto target
    #    (revoking old balancer — N3), and rekey fronts onto target balancer (C10-L4 / C11-L1 / C12-I2).
    if cur_phase < 3:
        all_fronts = t.fronts()
        min_quorum = front_quorum(len(all_fronts))
        updated_fronts: list[str] = []
        failed_fronts: dict[str, str] = {}
        for front in all_fronts:
            try:
                t.ssh(front, "set-master-address", input=(old_backup + "\n").encode("ascii"), timeout=30)
                updated_fronts.append(front)
            except Exception as exc:
                failed_fronts[front] = str(exc)
        if len(updated_fronts) < min_quorum:
            raise RuntimeError(
                f"move-address aborted before vault promote: only {len(updated_fronts)}/{len(all_fronts)} fronts "
                f"accepted set-master-address (quorum={min_quorum}, failed={failed_fronts})"
            )
        if failed_fronts:
            print(f"WARNING: unreachable fronts during move-address set-master-address: {failed_fronts}", file=sys.stderr)
        rotate_health_auth(t, balancer=target, fronts=updated_fronts)
        register_fronts(
            t,
            rekey="all" if not failed_fronts else None,
            balancer=target,
            allow_partial=bool(failed_fronts),
            expected_master=old_backup,
        )
        if failed_fronts:
            for uf in updated_fronts:
                register_fronts(t, rekey=uf, balancer=target, allow_partial=True, expected_master=old_backup)
            degraded = sorted(set(move_state.get("degraded_fronts", [])) | set(failed_fronts.keys()))
            move_state["degraded_fronts"] = degraded
        _save_move_state("fronts_updated")
        cur_phase = 3

    # 3. Atomically promote backup -> master in vault ONCE (skipped cleanly on resume if already promoted — L-3).
    # Also verify current vault_status() before calling promote-backup so a lost reply after vault commit
    # never double-promotes to a third address.
    if cur_phase < 4:
        cur_vst = t.vault_status()
        cur_v_master = str(cur_vst.get("master", "")).strip().lower()
        cur_v_backup = str(cur_vst.get("backup", "")).strip().lower()
        if cur_v_master == old_backup and _onion_re.fullmatch(cur_v_backup) and cur_v_backup not in {old_master, old_backup}:
            new_backup = cur_v_backup
        else:
            promoted = t.vault_promote_backup()
            prom_master = str(promoted.get("new_master", "")).strip().lower()
            new_backup = str(promoted.get("new_backup", "")).strip().lower()
            if prom_master != old_backup:
                raise RuntimeError(f"vault promote-backup mismatch: expected new_master={old_backup}, got {promoted!r}")
            if not _onion_re.fullmatch(new_backup) or new_backup in {old_master, old_backup}:
                raise RuntimeError(f"vault promote-backup returned invalid new_backup: {new_backup!r}")
        move_state["new_backup"] = new_backup
        _save_move_state("promoted")
        cur_phase = 4
    else:
        new_backup = str(move_state["new_backup"])

    # 4. Sign & publish new address statement bundle (C11-L1: allow majority/quorum partial publish if a front is down).
    if cur_phase < 5:
        stmt = t.vault_sign_statement(old_backup, new_backup, old_master)
        t.write_build_file("static/address.txt.asc", stmt)
        pub = publish_site(t, allow_partial=True)
        move_state["published_version"] = pub["version"]
        if pub.get("failed_fronts"):
            degraded = sorted(set(move_state.get("degraded_fronts", [])) | set(pub["failed_fronts"]))
            move_state["degraded_fronts"] = degraded
        _save_move_state("published")
    else:
        pub = {"version": move_state.get("published_version")}

    # 5. Permanently burn & prune the old (seized) balancer using the identity snapshotted at
    #    latch time (C10-M1 / C12-M1), finalize inventory, and clear latch.
    inv_raw = t.read_admin_file("inventory.json")
    inv = json.loads(inv_raw.decode("utf-8")) if inv_raw else {}
    burned_entry = None
    if old_balancer and old_balancer != target:
        old_onion = str(move_state.get("old_balancer_onion") or "").strip().lower()
        old_hk = str(move_state.get("old_balancer_ssh_host_key") or "").strip()
        if not old_onion and not old_hk:
            old_onion, old_hk = _node_burned_kwargs(t, old_balancer)
        burned_entry = burn_node(t, old_balancer, admin_onion=old_onion, ssh_host_key=old_hk)
        try:
            prune_node_from_admin(t, old_balancer, "balancer")
        except Exception:
            pass
        inv_raw_after = t.read_admin_file("inventory.json")
        if inv_raw_after:
            try:
                inv = json.loads(inv_raw_after.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
        inv.pop(old_balancer, None)

    inv["active_balancer"] = target
    inv["master_address"] = old_backup
    inv["backup_address"] = new_backup
    inv["supersedes"] = old_master
    t.write_admin_file("inventory.json", (json.dumps(inv, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o644)
    # C10-L2: baseline target balancer's boot_id on finalization.
    try:
        tgt_boot = t.ssh(target, "get-boot-id", timeout=20).decode("utf-8", errors="replace").strip()
        if tgt_boot:
            t.write_admin_file(f"state/balancer_boot_id_{target}", (tgt_boot + "\n").encode("utf-8"))
    except Exception:
        t.delete_admin_file(f"state/balancer_boot_id_{target}")
    t.write_admin_file("state/balancer_status", b"ok\n", mode=0o644)
    t.delete_admin_file("state/move_target")
    t.delete_admin_file("state/move_state.json")
    t.delete_admin_file("state/planned_reboot")

    print(
        json.dumps(
            {
                "old_master": old_master,
                "new_master": old_backup,
                "new_backup": new_backup,
                "balancer": target,
                "burned_balancer": burned_entry,
                "degraded_fronts": move_state.get("degraded_fronts", []),
                "published_version": pub["version"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blogctl",
        description="Unified deployment & Day-2 maintenance CLI for the Anonymous Onion Blog (PoC & Production).",
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "poc", "live", "prod"],
        default="auto",
        help="Execution mode (poc=offline tornet, live=real public Tor via bridges, prod=Qubes/Tails).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help=f"Production config.json path (default: {DEFAULT_PROD_CONFIG}).",
    )
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON where supported.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # PoC quick lifecycle
    p_up = sub.add_parser("up", help="One-command PoC bring-up (provision, load key, register fronts, publish v1).")
    p_up.add_argument("--build", action="store_true", help="Rebuild Docker images via poc/bin/build.sh first.")
    p_up.add_argument("--reset", action="store_true", help="Reset PoC volumes and provision fresh keys.")

    p_down = sub.add_parser("down", help="Stop PoC containers cleanly.")
    p_down.add_argument("--all", action="store_true", help="Also stop the private tornet containers.")

    p_test = sub.add_parser("test", help="Run PoC unit tests and integration/scenario suite.")
    p_test.add_argument("--checks-only", action="store_true")
    p_test.add_argument("--past-checkpoint", action="store_true")

    # Fleet dashboard
    sub.add_parser("status", help="Show single-glance health across all fronts, balancer, and master descriptor.")

    # Publishing
    p_post = sub.add_parser("new-post", help="Scaffold a clean UTC Markdown post in the build compartment.")
    p_post.add_argument("--title", required=True)
    p_post.add_argument("--slug", default=None)
    p_post.add_argument("--body", default=None)

    p_pub = sub.add_parser("publish", help="Build, leak-check, sign, and upload bundle (auto-increments version).")
    p_pub.add_argument("--version", type=int, default=None, help="Explicit version (default: active max + 1).")
    p_pub.add_argument("--sde", type=int, default=None, help="SOURCE_DATE_EPOCH (default: 00:00 UTC today).")

    # Production bootstrap & workstation setup
    p_kit = sub.add_parser("bootstrap-bundle", help="Build self-contained Debian 13 VPS hardening/bootstrap kit.")
    p_kit.add_argument("--role", choices=["front", "balancer", "both"], required=True)
    p_kit.add_argument("--out", type=Path, required=True, help="Output directory for tarball + SHA256SUMS.")
    p_kit.add_argument("--captcha-bin", type=Path, default=None, help="Pre-built endgame-captcha binary (front).")
    p_kit.add_argument("--include-captcha-source", action="store_true", help="Include vendored Rust captcha source.")

    p_ci = sub.add_parser("cloud-init", help="Generate stateless Debian 13 #cloud-config YAML for zero-touch VPS creation.")
    p_ci.add_argument("--role", choices=["front", "balancer", "both"], required=True)
    p_ci.add_argument("--out", type=Path, required=True)
    p_ci.add_argument("--captcha-bin", type=Path, default=None, help="Pre-built endgame-captcha binary (front).")
    p_ci.add_argument("--allow-bootstrap-ssh", action="store_true", help="Keep temporary SSH port open until lockdown.")
    p_ci.add_argument("--bootstrap-ssh-port", type=int, default=22)

    p_exp = sub.add_parser("export-spec", help="Export the current live fleet into a declarative public-only fleet.json.")
    p_exp.add_argument("--out", type=Path, default=None, help="File path to write (default: stdout).")

    p_diff = sub.add_parser("diff", help="Show what `blogctl apply --spec` would add, replace, prune, or re-register.")
    p_diff.add_argument("--spec", type=Path, required=True, help="Path to declarative fleet.json.")

    p_apply = sub.add_parser("apply", help="Declaratively converge fleet keys, public lockdown scripts, policy, and balancer to fleet.json.")
    p_apply.add_argument("--spec", type=Path, required=True, help="Path to declarative fleet.json.")
    p_apply.add_argument("--out", type=Path, default=None, help="Directory to write apply-public-<name>.sh for new/replaced nodes.")
    p_apply.add_argument("--dry-run", action="store_true", help="Print plan without making changes.")
    p_apply.add_argument(
        "--allow-balancer-switch",
        action="store_true",
        help="Explicitly allow pruning/switching away from the current active_balancer (C10-M1).",
    )

    p_qubes = sub.add_parser("qubes-setup", help="Generate Qubes OS dom0 policy, qrexec RPCs, and Tails templates.")
    p_qubes.add_argument("--out", type=Path, required=True)
    p_qubes.add_argument("--admin-qube", default="blog-admin")
    p_qubes.add_argument("--build-qube", default="blog-build")
    p_qubes.add_argument("--sign-qube", default="blog-sign")
    p_qubes.add_argument("--vault-qube", default="blog-vault")

    p_eg = sub.add_parser("verify-endgame", help="Verify Dread EndGameV3.tar.gz SHA-256, PGP sig, and kept-file diff.")
    p_eg.add_argument("--archive", type=Path, required=True)
    p_eg.add_argument("--sig", type=Path, default=None)
    p_eg.add_argument("--keyring", type=Path, default=None)
    p_eg.add_argument("--expected-sha256", default=EXPECTED_ARCHIVE_SHA256)
    p_eg.add_argument("--allow-sha-mismatch", action="store_true")
    p_eg.add_argument("--allow-unsigned", action="store_true", help="Explicitly skip OpenPGP signature gate (PoC/local testing only).")

    # Enrollment & fleet ops
    p_enr = sub.add_parser("enroll", help="Enroll a bootstrapped VPS (generate per-machine keys, pin host key, emit lockdown script).")
    p_enr.add_argument("--name", required=True, help="Logical host alias (e.g. front1, balancer, balancer-b).")
    p_enr.add_argument("--role", choices=["front", "balancer"], required=True)
    p_enr.add_argument("--enrollment", type=Path, required=True, help="Path to enrollment.json emitted by install.sh.")
    p_enr.add_argument("--out", type=Path, default=None, help="Directory to write apply-public-<name>.sh.")
    p_enr.add_argument("--bootstrap-ssh", default=None, help="Optional root@<ip> (requires --bootstrap-host-key; prefer provider console).")
    p_enr.add_argument("--bootstrap-host-key", default=None, help="Pinned bootstrap SSH host public key (required with --bootstrap-ssh).")
    p_enr.add_argument("--allow-no-balancer-auth", action="store_true", help="Cold-init only: enroll front before balancer exists.")

    p_reg = sub.add_parser("register-fronts", help="(Re)register front instance onions on the balancer.")
    p_reg.add_argument("--rekey", default=None, help="Front name or 'all' to restart/rekey before registering.")
    p_reg.add_argument("--balancer", default=None)

    p_rep = sub.add_parser("replace-front", help="One-command rekey or full VPS replacement for a front.")
    p_rep.add_argument("front", help="Front name (e.g. front3).")
    p_rep.add_argument("--rekey-only", action="store_true", help="Restart/rekey existing front and re-register.")
    p_rep.add_argument("--enrollment", type=Path, default=None, help="enrollment.json from fresh replacement VPS.")
    p_rep.add_argument("--out", type=Path, default=None, help="Directory to write apply-public-<front>.sh.")
    p_rep.add_argument("--bootstrap-ssh", default=None)
    p_rep.add_argument("--bootstrap-host-key", default=None, help="Pinned bootstrap SSH host public key (required with --bootstrap-ssh).")

    p_rk = sub.add_parser("rekey-fronts", help="Staggered one-by-one front re-keying (bounds seized-front clone window <= 24h — M-5).")
    p_rk.add_argument("--front", action="append", default=None, help="Specific front(s) to rekey (default: all).")
    p_rk.add_argument("--balancer", default=None)

    p_rb = sub.add_parser("reboot-balancer", help="Fail-closed planned balancer reboot (600s window + vault tmpfs reprovision).")
    p_rb.add_argument("--target", default=None)

    sub.add_parser(
        "latch",
        help="Manually latch state/balancer_status=compromised (blocks all balancer ops until move-address — C12-L3).",
    )

    p_mv = sub.add_parser("move-address", help="Fail-closed address move to offline backup onion on a fresh balancer.")
    p_mv.add_argument("--confirmed", action="store_true", help="Required confirmation flag.")
    p_mv.add_argument(
        "--target",
        required=True,
        help="Never-used replacement balancer name enrolled in inventory.json (e.g. balancer-b, balancer-c).",
    )

    # Weekly & monthly maintenance
    sub.add_parser("verify", help="Weekly integrity probe: verify cross-front consistency & all PGP signatures.")
    p_ren = sub.add_parser("renew-statement", help="Re-sign /address.txt.asc via offline vault (--derive) and publish (C8-L4).")
    p_ren.add_argument("--no-publish", action="store_true", help="Write renewed address.txt.asc to build without publishing yet.")

    p_upg = sub.add_parser("upgrade", help="Weekly rolling OS security upgrade across fronts one at a time.")
    p_upg.add_argument("--front", action="append", default=None, help="Specific front(s) to upgrade (default: all).")
    p_upg.add_argument("--dry-run", action="store_true", help="Preview pending apt upgrades without modifying fronts.")
    p_upg.add_argument("--force", action="store_true", help="Override >=3/4 healthy pre-check.")

    p_watch = sub.add_parser("watch", help="Run auto-calibrating balancer watchdog (H9: alerts without auto-latch unless --auto-latch).")
    p_watch.add_argument("--admin-timeout", type=float, default=None)
    p_watch.add_argument("--republish-timeout", type=float, default=None)
    p_watch.add_argument("--auto-calibrate", action="store_true")
    p_watch.add_argument("--auto-latch", action="store_true", help="Automatically write state/balancer_status=compromised on loss.")
    p_watch.add_argument("--duration", type=float, default=0.0, help="0 = run continuously until loss.")
    p_watch.add_argument("--interval", type=float, default=15.0)
    p_watch.add_argument("--notify-cmd", default=None, help="Optional shell command invoked on LOSS (reason on stdin).")

    p_drill = sub.add_parser("drill", help="Run monthly rotating operational drill (1=rekey, 2=reboot, 3=verify, 4=leakcheck).")
    p_drill.add_argument("--month", choices=["1", "2", "3", "4", "all"], required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "up":
        return _cmd_up(args)
    if args.cmd == "down":
        return _cmd_down(args)
    if args.cmd == "test":
        return _cmd_test(args)

    if args.cmd == "bootstrap-bundle":
        roles = ["front", "balancer"] if args.role == "both" else [args.role]
        out_list = [
            build_bootstrap_bundle(
                r,
                args.out,
                captcha_bin=args.captcha_bin if r == "front" else None,
                include_captcha_source=args.include_captcha_source if r == "front" else False,
            )
            for r in roles
        ]
        print(json.dumps(out_list if len(out_list) > 1 else out_list[0], indent=2, sort_keys=True))
        return 0

    if args.cmd == "cloud-init":
        roles = ["front", "balancer"] if args.role == "both" else [args.role]
        out_list = [
            generate_cloud_init(
                r,
                args.out,
                captcha_bin=args.captcha_bin if r == "front" else None,
                allow_bootstrap_ssh=args.allow_bootstrap_ssh,
                bootstrap_ssh_port=args.bootstrap_ssh_port,
            )
            for r in roles
        ]
        print(json.dumps(out_list if len(out_list) > 1 else out_list[0], indent=2, sort_keys=True))
        return 0

    if args.cmd == "qubes-setup":
        res = generate_qubes_kit(
            args.out,
            admin_qube=args.admin_qube,
            build_qube=args.build_qube,
            sign_qube=args.sign_qube,
            vault_qube=args.vault_qube,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "verify-endgame":
        res = verify_endgame_archive(
            args.archive,
            sig=args.sig,
            keyring=args.keyring,
            expected_sha256=args.expected_sha256,
            allow_sha_mismatch=args.allow_sha_mismatch,
            allow_unsigned=args.allow_unsigned,
        )
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(f"EndGame Gate: {'PASS' if res['gate_passed'] else 'FAIL'}")
            print(f"  SHA-256 match : {res['sha256_match']} ({res['actual_sha256']})")
            print(f"  PGP signature : {res['sig_ok'] if res['sig_checked'] else 'skipped'} ({res['sig_detail']})")
            print(f"  Identical     : {len(res['identical_files'])} kept files")
            if res["missing_in_archive"]:
                print(f"  Missing       : {res['missing_in_archive']}")
            if res["changed_files"]:
                print(f"  Changed       : {res['changed_files']}")
                for fname, diff in res["diffs"].items():
                    print(f"\n--- DIFF {fname} ---\n{diff}")
        return 0 if res["gate_passed"] else 1

    if args.cmd == "move-address":
        return _cmd_move_address(args)

    t = _make_transport(args)

    if args.cmd == "latch":
        res = latch_compromised(t)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "export-spec":
        spec_dict = export_fleet_spec(t)
        rendered = json.dumps(spec_dict, indent=2, sort_keys=True) + "\n"
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(rendered, encoding="utf-8")
            print(f"Wrote {args.out}")
        else:
            print(rendered, end="")
        return 0

    if args.cmd == "diff":
        spec = FleetSpec.from_file(args.spec)
        plan = diff_fleet(t, spec)
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0 if plan["in_sync"] else 1

    if args.cmd == "apply":
        spec = FleetSpec.from_file(args.spec)
        try:
            res = apply_fleet(
                t,
                spec,
                out_dir=args.out,
                dry_run=args.dry_run,
                allow_balancer_switch=args.allow_balancer_switch,
            )
        except PermissionError as exc:
            print(str(exc), file=sys.stderr)
            return 3
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res.get("ok", True) else 1

    if args.cmd == "status":
        st = fleet_status(t)
        if args.json:
            print(json.dumps(st, indent=2, sort_keys=True))
        else:
            _print_status_human(st)
        return 0 if st["overall_ok"] else 1

    if args.cmd == "new-post":
        res = scaffold_new_post(t, args.title, slug=args.slug, body=args.body)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "publish":
        res = publish_site(t, version=args.version, sde=args.sde)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "enroll":
        enrollment = json.loads(args.enrollment.read_text(encoding="utf-8"))
        res = enroll_machine(
            t,
            name=args.name,
            role=args.role,
            enrollment=enrollment,
            out_dir=args.out,
            bootstrap_ssh=args.bootstrap_ssh,
            bootstrap_host_key=args.bootstrap_host_key,
            allow_no_balancer_auth=args.allow_no_balancer_auth,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "register-fronts":
        try:
            res = register_fronts(t, rekey=args.rekey, balancer=args.balancer)
        except PermissionError as exc:
            print(str(exc), file=sys.stderr)
            return 3
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "rekey-fronts":
        try:
            res = rekey_fronts_staggered(t, fronts=args.front, balancer=args.balancer)
        except PermissionError as exc:
            print(str(exc), file=sys.stderr)
            return 3
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "replace-front":
        try:
            if args.rekey_only:
                res = register_fronts(t, rekey=args.front)
                print(json.dumps(res, indent=2, sort_keys=True))
                return 0
            if args.enrollment is None:
                print("Specify either --rekey-only or --enrollment <enrollment.json>.", file=sys.stderr)
                return 2
            enrollment = json.loads(args.enrollment.read_text(encoding="utf-8"))
            enr = enroll_machine(
                t,
                name=args.front,
                role="front",
                enrollment=enrollment,
                out_dir=args.out,
                bootstrap_ssh=args.bootstrap_ssh,
                bootstrap_host_key=args.bootstrap_host_key,
            )
            reg = register_fronts(t) if args.bootstrap_ssh else {"deferred": "run `blogctl register-fronts` after applying public script on VPS"}
            print(json.dumps({"enroll": enr, "register": reg}, indent=2, sort_keys=True))
            return 0
        except PermissionError as exc:
            print(str(exc), file=sys.stderr)
            return 3

    if args.cmd == "reboot-balancer":
        try:
            res = reboot_balancer(t, target=args.target)
        except PermissionError as exc:
            print(str(exc), file=sys.stderr)
            return 3
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "verify":
        res = verify_integrity(t)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1

    if args.cmd == "renew-statement":
        res = renew_statement(t, publish=not args.no_publish)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "upgrade":
        res = rolling_upgrade(t, fronts=args.front, dry_run=args.dry_run, force=args.force)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "watch":
        return watch_balancer(
            t,
            admin_timeout_s=args.admin_timeout,
            republish_timeout_s=args.republish_timeout,
            auto_calibrate=args.auto_calibrate,
            auto_latch=args.auto_latch,
            duration_s=args.duration,
            interval_s=args.interval,
            notify_cmd=args.notify_cmd,
        )

    if args.cmd == "drill":
        months = [1, 2, 3, 4] if args.month == "all" else [int(args.month)]
        results = [run_drill(t, m) for m in months]
        all_ok = all(r.get("ok") for r in results)
        print(json.dumps(results if len(results) > 1 else results[0], indent=2, sort_keys=True))
        return 0 if all_ok else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
