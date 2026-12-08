"""Declarative, stateless fleet-as-code reconciler (`export-spec`, `diff`, `apply`).

A single public-only `fleet.json` file declares the desired fleet topology and
defense policy. Zero secrets live in `fleet.json` (only `.onion` addresses,
public SSH host keys, and boolean toggles).

Workflow for stateless immutable replacements:
  1. Boot a fresh Debian 13 VPS using `blogctl cloud-init` (or `bootstrap-bundle`).
  2. Replace the node's entry in `fleet.json` with its new `enrollment.json` values.
  3. Run `blogctl diff --spec fleet.json` -> `blogctl apply --spec fleet.json`.
     Old keys/configs/balancer auth are automatically pruned; new per-machine keys
     and public lockdown scripts are generated; the balancer converges cleanly.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from onionops.fleet import (
    _node_burned_kwargs,
    assert_balancer_not_latched,
    assert_not_burned,
    burn_node,
    enroll_machine,
    fleet_status,
    register_fronts,
    rotate_health_auth,
)
from onionops.transport import Transport

_V3_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")
_SAFE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_HOST_KEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa)\s+[A-Za-z0-9+/=]+")


@dataclass(frozen=True)
class NodeSpec:
    name: str
    role: str  # "front" | "balancer"
    admin_onion: str
    ssh_host_key: str
    health_onion: str = ""

    def identity_tuple(self) -> tuple[str, str, str]:
        return (self.admin_onion, self.health_onion, self.ssh_host_key)


def _parse_bool(val: Any, *, default: bool) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if isinstance(val, str):
        low = val.strip().lower()
        if low in {"1", "true", "yes", "on"}:
            return True
        if low in {"0", "false", "no", "off", ""}:
            return False
    raise ValueError(f"invalid boolean policy value: {val!r}")


@dataclass(frozen=True)
class PolicySpec:
    intro_dos: bool = True
    pow_queue: bool = False
    vanguards: bool = True
    slot_seconds: int = 86400
    admin_timeout_s: int = 1800

    def render_front_env(self) -> str:
        return (
            "# Managed by `blogctl apply` (do not hand-edit)\n"
            f"INTRO_DOS={'1' if self.intro_dos else '0'}\n"
            f"POW_QUEUE={'1' if self.pow_queue else '0'}\n"
            f"VANGUARDS={'1' if self.vanguards else '0'}\n"
            f"SLOT_SECONDS={self.slot_seconds}\n"
        )


@dataclass(frozen=True)
class FleetSpec:
    schema_version: int
    mode: str
    policy: PolicySpec
    balancer: NodeSpec
    fronts: tuple[NodeSpec, ...]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FleetSpec":
        version = int(raw.get("schema_version", 1))
        if version != 1:
            raise ValueError(f"unsupported fleet spec schema_version: {version}")

        mode = str(raw.get("mode", "qubes")).strip().lower()
        if mode not in {"poc", "live", "qubes", "tails"}:
            raise ValueError(f"invalid mode in fleet spec: {mode!r}")

        pol_raw = raw.get("policy") or {}
        policy = PolicySpec(
            intro_dos=_parse_bool(pol_raw.get("intro_dos"), default=True),
            pow_queue=_parse_bool(pol_raw.get("pow_queue"), default=False),
            vanguards=_parse_bool(pol_raw.get("vanguards"), default=True),
            slot_seconds=int(pol_raw.get("slot_seconds", 86400)),
            admin_timeout_s=int(pol_raw.get("admin_timeout_s", 1800)),
        )

        bal_raw = raw.get("balancer")
        if not isinstance(bal_raw, dict):
            raise ValueError("fleet spec missing 'balancer' object")
        balancer = _parse_node(bal_raw, role="balancer")

        fronts_raw = raw.get("fronts")
        if not isinstance(fronts_raw, list) or not fronts_raw:
            raise ValueError("fleet spec must define at least one entry in 'fronts'")
        fronts = tuple(_parse_node(item, role="front") for item in fronts_raw)

        all_list = [balancer, *fronts]
        names = [n.name for n in all_list]
        if len(names) != len(set(names)):
            raise ValueError(f"duplicate node names in fleet spec: {names}")
        admin_onions = [n.admin_onion for n in all_list]
        if len(admin_onions) != len(set(admin_onions)):
            raise ValueError("duplicate admin_onion across nodes in fleet spec (C12-L1)")
        host_keys = [n.ssh_host_key for n in all_list]
        if len(host_keys) != len(set(host_keys)):
            raise ValueError("duplicate ssh_host_key across nodes in fleet spec (C12-L1)")
        health_onions = [f.health_onion for f in fronts if f.health_onion]
        if len(health_onions) != len(set(health_onions)):
            raise ValueError("duplicate health_onion across fronts in fleet spec (C12-L1)")

        return cls(
            schema_version=version,
            mode=mode,
            policy=policy,
            balancer=balancer,
            fronts=fronts,
        )

    @classmethod
    def from_file(cls, path: Path) -> "FleetSpec":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def all_nodes(self) -> dict[str, NodeSpec]:
        out = {self.balancer.name: self.balancer}
        for f in self.fronts:
            out[f.name] = f
        return out


def _normalize_host_key(raw: str) -> str:
    parts = raw.strip().split()
    if len(parts) < 2:
        raise ValueError(f"invalid ssh_host_key: {raw!r}")
    normalized = f"{parts[0]} {parts[1]}"
    if not _HOST_KEY_RE.match(normalized):
        raise ValueError(f"invalid ssh_host_key format: {raw!r}")
    return normalized


def _parse_node(raw: dict[str, Any], *, role: str) -> NodeSpec:
    name = str(raw.get("name", "")).strip()
    # C9-L9: enforce exact same _SAFE_NAME_RE as enroll_machine and validate_ssh_dest.
    if not name or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name):
        raise ValueError(f"invalid node name: {name!r}")
    admin_onion = str(raw.get("admin_onion", "")).strip().lower()
    if not _V3_ONION_RE.fullmatch(admin_onion):
        raise ValueError(f"node {name!r} has invalid admin_onion: {admin_onion!r}")
    ssh_host_key = _normalize_host_key(str(raw.get("ssh_host_key", "")))
    health_onion = str(raw.get("health_onion", "")).strip().lower()
    if role == "front" and not _V3_ONION_RE.fullmatch(health_onion):
        raise ValueError(f"front {name!r} has invalid health_onion: {health_onion!r}")
    return NodeSpec(
        name=name,
        role=role,
        admin_onion=admin_onion,
        ssh_host_key=ssh_host_key,
        health_onion=health_onion if role == "front" else "",
    )


def _read_current_known_hosts(t: Transport) -> dict[str, str]:
    raw = t.read_admin_file("ssh/known_hosts")
    if not raw:
        return {}
    mapping: dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        parts = line.strip().split()
        if len(parts) >= 3:
            mapping[parts[0].lower()] = f"{parts[1]} {parts[2]}"
    return mapping


def _read_current_inventory(t: Transport) -> dict[str, Any]:
    raw = t.read_admin_file("inventory.json")
    if not raw:
        return {}
    data = json.loads(raw.decode("utf-8"))
    return data if isinstance(data, dict) else {}


def export_fleet_spec(t: Transport) -> dict[str, Any]:
    """Export the currently provisioned cluster into a declarative public-only `fleet.json`."""
    inv = _read_current_inventory(t)
    kh = _read_current_known_hosts(t)
    bal_name = t.active_balancer()

    def build_entry(name: str, role: str) -> dict[str, Any]:
        meta = inv.get(name)
        if not isinstance(meta, dict) or not meta.get("admin_onion"):
            raise RuntimeError(f"inventory.json missing admin_onion for {name!r}")
        admin_onion = str(meta["admin_onion"]).strip().lower()
        hk = kh.get(admin_onion)
        if not hk:
            raise RuntimeError(f"known_hosts missing pinned SSH host key for {name!r} ({admin_onion})")
        entry: dict[str, Any] = {
            "name": name,
            "admin_onion": admin_onion,
            "ssh_host_key": hk,
        }
        if role == "front":
            entry["health_onion"] = str(meta.get("health_onion", "")).strip().lower()
        return entry

    fronts = [build_entry(f, "front") for f in t.fronts()]
    balancer = build_entry(bal_name, "balancer")

    return {
        "schema_version": 1,
        "mode": t.mode_name,
        "policy": {
            "intro_dos": True,
            "pow_queue": False,
            "vanguards": True,
            "slot_seconds": t.slot_seconds,
            "admin_timeout_s": t.admin_timeout_s,
        },
        "balancer": balancer,
        "fronts": fronts,
    }


def diff_fleet(t: Transport, spec: FleetSpec) -> dict[str, Any]:
    """Compute a read-only reconciliation plan comparing desired *spec* vs live admin/fleet state."""
    inv = _read_current_inventory(t)
    kh = _read_current_known_hosts(t)

    current_nodes: dict[str, NodeSpec] = {}
    for name, meta in inv.items():
        if not isinstance(meta, dict) or "admin_onion" not in meta:
            continue
        admin_onion = str(meta["admin_onion"]).strip().lower()
        health_onion = str(meta.get("health_onion", "")).strip().lower()
        hk = kh.get(admin_onion, "")
        role = "front" if health_onion else "balancer"
        current_nodes[name] = NodeSpec(
            name=name,
            role=role,
            admin_onion=admin_onion,
            ssh_host_key=hk,
            health_onion=health_onion,
        )

    desired_nodes = spec.all_nodes()
    to_add: list[dict[str, Any]] = []
    to_replace: list[dict[str, Any]] = []
    unchanged: list[str] = []
    to_prune: list[dict[str, Any]] = []

    for name, desired in sorted(desired_nodes.items()):
        cur = current_nodes.get(name)
        if cur is None:
            to_add.append({"name": name, "role": desired.role, "admin_onion": desired.admin_onion})
        elif cur.identity_tuple() != desired.identity_tuple() or cur.role != desired.role:
            to_replace.append(
                {
                    "name": name,
                    "role": desired.role,
                    "old_admin_onion": cur.admin_onion,
                    "new_admin_onion": desired.admin_onion,
                    "host_key_changed": cur.ssh_host_key != desired.ssh_host_key,
                    "health_onion_changed": cur.health_onion != desired.health_onion,
                }
            )
        else:
            unchanged.append(name)

    for name, cur in sorted(current_nodes.items()):
        if name not in desired_nodes:
            to_prune.append({"name": name, "role": cur.role, "admin_onion": cur.admin_onion})

    # Check balancer registration drift if balancer is already unchanged and reachable.
    balancer_needs_register = False
    registered_front_names: list[str] = []
    dropped_front_names: list[str] = []
    if spec.balancer.name in unchanged:
        try:
            st = fleet_status(t)
            bal = st.get("balancer", {})
            reg_entries = [f for f in bal.get("fronts", []) if isinstance(f, dict) and f.get("name")]
            registered_front_names = sorted(str(f["name"]) for f in reg_entries)
            reg_by_name = {
                str(f["name"]): (
                    str(f.get("instance", "")).strip().lower(),
                    str(f.get("health", "")).strip().lower(),
                )
                for f in reg_entries
            }
            dropped_front_names = sorted(
                str(d.get("name", "")) for d in bal.get("dropped", []) if isinstance(d, dict) and d.get("name")
            )
            desired_front_names = sorted(f.name for f in spec.fronts)
            if registered_front_names != desired_front_names or dropped_front_names:
                balancer_needs_register = True
            else:
                # H-A: also detect live instance or ephemeral health-onion drift between fronts and balancer.
                live_fronts = st.get("fronts", {})
                for fname in desired_front_names:
                    lf = live_fronts.get(fname) if isinstance(live_fronts, dict) else None
                    if not isinstance(lf, dict) or not lf.get("reachable"):
                        continue
                    live_inst = str(lf.get("instance_hostname", "")).strip().lower()
                    live_health = str(lf.get("health_hostname", "")).strip().lower()
                    reg_inst, reg_health = reg_by_name.get(fname, ("", ""))
                    if (live_inst and live_inst != reg_inst) or (live_health and reg_health and live_health != reg_health):
                        balancer_needs_register = True
                        break
        except Exception:
            balancer_needs_register = True
    else:
        balancer_needs_register = True

    in_sync = not to_add and not to_replace and not to_prune and not balancer_needs_register
    return {
        "in_sync": in_sync,
        "add": to_add,
        "replace": to_replace,
        "prune": to_prune,
        "unchanged": unchanged,
        "balancer_needs_register": balancer_needs_register,
        "registered_fronts": registered_front_names,
        "dropped_fronts": dropped_front_names,
        "policy": {
            "intro_dos": spec.policy.intro_dos,
            "pow_queue": spec.policy.pow_queue,
            "vanguards": spec.policy.vanguards,
            "slot_seconds": spec.policy.slot_seconds,
            "admin_timeout_s": spec.policy.admin_timeout_s,
        },
    }


def prune_node_from_admin(t: Transport, name: str, role: str) -> None:
    """Remove stale keys, auth files, ssh config, known_hosts, boot_id, and inventory entry for *name*."""
    script = r"""
import json, os, re, sys
from pathlib import Path

req = json.loads(sys.stdin.read())
name = req["name"]
home = Path(req["admin_home"])
ssh_dir = home / "ssh"
auth_dir = home / "auth"
inv_path = home / "inventory.json"

old_onion = None
if inv_path.is_file():
    inv = json.loads(inv_path.read_text(encoding="utf-8"))
    if isinstance(inv, dict) and name in inv:
        entry = inv.pop(name)
        if isinstance(entry, dict):
            old_onion = str(entry.get("admin_onion", "")).strip().lower() or None
        inv_path.write_text(json.dumps(inv, indent=2, sort_keys=True) + "\n", encoding="utf-8")

for p in (
    ssh_dir / f"{name}_admin",
    ssh_dir / f"{name}_admin.pub",
    ssh_dir / f"{name}_inbox",
    ssh_dir / f"{name}_inbox.pub",
    auth_dir / f"{name}.auth_private",
):
    if p.exists():
        p.unlink()

cfg_path = ssh_dir / "config"
if cfg_path.is_file():
    blocks = [b.strip() for b in re.split(r"\n{2,}", cfg_path.read_text(encoding="utf-8")) if b.strip()]
    kept = [b for b in blocks if not b.splitlines()[0].strip().startswith(f"Match originalhost {name} ")]
    cfg_path.write_text(("\n\n".join(kept) + "\n") if kept else "", encoding="utf-8")
    os.chmod(cfg_path, 0o600)

kh_path = ssh_dir / "known_hosts"
if kh_path.is_file() and old_onion:
    kept_kh = [
        ln for ln in kh_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and ln.strip().split()[0].lower() != old_onion
    ]
    kh_path.write_text(("\n".join(kept_kh) + "\n") if kept_kh else "", encoding="utf-8")
"""
    admin_home = "/home/op" if t.mode_name in {"poc", "live"} else str(getattr(t, "cfg").admin_home)
    t.admin_python(script, input=json.dumps({"name": name, "admin_home": admin_home}).encode("utf-8"), timeout=30)
    if role == "balancer":
        t.delete_admin_file(f"state/balancer_boot_id_{name}")

    if role == "front" and _SAFE_NAME_RE.fullmatch(name):
        try:
            t.ssh(t.active_balancer(), f"rm-health-auth {name}", check=False, timeout=20)
        except Exception:
            pass


_prune_node_from_admin = prune_node_from_admin


def apply_fleet(
    t: Transport,
    spec: FleetSpec,
    *,
    out_dir: Path | None = None,
    dry_run: bool = False,
    allow_balancer_switch: bool = False,
) -> dict[str, Any]:
    """Declaratively converge admin keys, public enrollment scripts, policy, and balancer config to *spec*."""
    plan = diff_fleet(t, spec)
    if dry_run:
        return {"dry_run": True, "plan": plan, "applied": False}

    # C12-M1: refuse `apply` unconditionally while latched `compromised` or while `state/move_state.json`
    # exists — NO move_target exception (only `move-address` may touch the fleet during an address move).
    status_flag = (t.read_admin_file("state/balancer_status") or b"").decode("utf-8", errors="replace").strip().lower()
    if status_flag == "compromised" or t.read_admin_file("state/move_state.json") is not None:
        raise PermissionError(
            "REFUSED: fleet is latched `compromised` or has an in-progress address move (`state/move_state.json`). "
            "Complete `blogctl move-address --confirmed --target <new-balancer>` (then `blogctl export-spec`) "
            "before running `blogctl apply`."
        )

    # M-3 / C10-M1: check latch AND burned-node blocklist across ALL spec nodes BEFORE taking any action.
    assert_balancer_not_latched(t, spec.balancer.name)
    for node in spec.all_nodes().values():
        assert_not_burned(t, node.name, admin_onion=node.admin_onion, ssh_host_key=node.ssh_host_key)

    # C10-M1 / C12-M1: refuse pruning or switching away from the active balancer via a stale fleet.json
    # unless the operator explicitly confirms `--allow-balancer-switch`.
    current_active_bal = t.active_balancer()
    pruning_active_bal = any(item.get("name") == current_active_bal for item in plan["prune"])
    switching_active_bal = bool(current_active_bal and (spec.balancer.name != current_active_bal or pruning_active_bal))
    if not allow_balancer_switch and switching_active_bal:
        raise PermissionError(
            f"REFUSED: fleet spec targets balancer {spec.balancer.name!r} while current active_balancer is "
            f"{current_active_bal!r}. For a seized/lost balancer, NEVER use `apply`: run "
            "`blogctl enroll --role balancer` -> `blogctl move-address --confirmed --target <new-balancer>` -> `blogctl export-spec`. "
            "For a planned non-compromise balancer swap, pass --allow-balancer-switch (which permanently burns the old balancer)."
        )

    old_bal_to_burn: tuple[str, str, str] | None = None
    if switching_active_bal and current_active_bal:
        old_onion, old_hk = _node_burned_kwargs(t, current_active_bal)
        if spec.balancer.name != current_active_bal:
            if old_onion and spec.balancer.admin_onion == old_onion:
                raise PermissionError(
                    f"REFUSED: spec balancer {spec.balancer.name!r} reuses active balancer {current_active_bal!r}'s admin_onion"
                )
            if old_hk and spec.balancer.ssh_host_key == old_hk:
                raise PermissionError(
                    f"REFUSED: spec balancer {spec.balancer.name!r} reuses active balancer {current_active_bal!r}'s ssh_host_key"
                )
        old_bal_to_burn = (current_active_bal, old_onion, old_hk)

    actions: dict[str, Any] = {
        "pruned": [],
        "burned": [],
        "enrolled": [],
        "health_auth_rotated": False,
        "policy_synced": [],
        "policy_results": {},
        "errors": [],
        "registered": None,
        "pending_manual_lockdown": [],
    }

    changed_names = [x["name"] for x in plan["add"]] + [x["name"] for x in plan["replace"]]
    # C9-L9: validate out_dir BEFORE pruning any existing nodes so apply never leaves the fleet half-pruned.
    if changed_names and out_dir is None:
        raise ValueError(
            f"REFUSED: --out <dir> is required before applying node additions/replacements ({changed_names}) "
            "so generated apply-public-<name>.sh scripts are not discarded."
        )

    # C12-M1: permanently burn old active balancer BEFORE pruning it during an explicit --allow-balancer-switch.
    if old_bal_to_burn is not None:
        bname, bonion, bhk = old_bal_to_burn
        burned_rec = burn_node(t, bname, admin_onion=bonion, ssh_host_key=bhk, reason="balancer_switch_apply")
        actions["burned"].append(burned_rec)

    # 1. Prune removed nodes
    for item in plan["prune"]:
        _prune_node_from_admin(t, item["name"], item["role"])
        actions["pruned"].append(item["name"])

    # 2. Enroll new or replaced nodes (balancer first so health-client-auth can be generated cleanly)
    all_nodes = spec.all_nodes()
    ordered_changed = sorted(changed_names, key=lambda n: (0 if all_nodes[n].role == "balancer" else 1, n))
    balancer_changed = any(all_nodes[n].role == "balancer" for n in ordered_changed)

    for name in ordered_changed:
        node = all_nodes[name]
        enrollment = {
            "admin_onion": node.admin_onion,
            "ssh_host_key": node.ssh_host_key,
        }
        if node.role == "front":
            enrollment["health_onion"] = node.health_onion
        res = enroll_machine(
            t,
            name=node.name,
            role=node.role,
            enrollment=enrollment,
            out_dir=out_dir,
            allow_no_balancer_auth=balancer_changed,
            auth_balancer=spec.balancer.name,
        )
        actions["enrolled"].append(res)
        if res.get("apply_script_path"):
            actions["pending_manual_lockdown"].append(res["apply_script_path"])

    # 3. Sync production /etc/onionblog/front.env policy via forced-command allowlist (H12 / M-6 / H-A).
    any_policy_reloaded = False
    if t.service_manager == "systemd":
        policy_payload = json.dumps(
            {
                "INTRO_DOS": spec.policy.intro_dos,
                "POW_QUEUE": spec.policy.pow_queue,
                "VANGUARDS": spec.policy.vanguards,
            }
        ).encode("utf-8")
        for f in spec.fronts:
            try:
                raw_pol = t.ssh(f.name, "set-policy", input=policy_payload, timeout=90).decode("utf-8").strip()
                parsed_pol = json.loads(raw_pol) if raw_pol else {}
                if not isinstance(parsed_pol, dict) or not parsed_pol.get("ok"):
                    actions["errors"].append(f"{f.name}: set-policy returned unexpected response: {raw_pol!r}")
                else:
                    actions["policy_synced"].append(f.name)
                    actions["policy_results"][f.name] = parsed_pol
                    if parsed_pol.get("reloaded") or parsed_pol.get("restarted"):
                        any_policy_reloaded = True
            except Exception as exc:
                actions["errors"].append(f"{f.name}: set-policy failed: {exc}")

    # 4. Update active_balancer in inventory.json
    inv = _read_current_inventory(t)
    if inv.get("active_balancer") != spec.balancer.name:
        inv["active_balancer"] = spec.balancer.name
        t.write_admin_file("inventory.json", (json.dumps(inv, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o644)

    # 5. If balancer changed and is locked down, rotate health client-auth across all fronts (revoking old balancer — N3).
    if balancer_changed and not actions["pending_manual_lockdown"]:
        rotate_health_auth(t, balancer=spec.balancer.name, fronts=[f.name for f in spec.fronts])
        actions["health_auth_rotated"] = True

    # 6. Re-register fronts on balancer if any topology/registration/policy drift exists and nodes are reachable.
    if plan["balancer_needs_register"] or actions["pruned"] or actions["enrolled"] or any_policy_reloaded:
        if not actions["pending_manual_lockdown"]:
            actions["registered"] = register_fronts(t, balancer=spec.balancer.name)
        else:
            actions["registered"] = {
                "deferred": "apply the generated public lockdown scripts on newly added/replaced VPSes, then re-run `blogctl apply --spec <file>`"
            }

    return {
        "ok": len(actions["errors"]) == 0,
        "dry_run": False,
        "plan": plan,
        "applied": True,
        "actions": actions,
    }
