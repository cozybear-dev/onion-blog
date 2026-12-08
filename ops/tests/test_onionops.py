"""Unit tests for ops/onionops (bootstrap kits, Qubes/Tails setup, EndGame verifier, CLI, transport)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = OPS_DIR.parent
POC_DIR = REPO_ROOT / "poc"
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from onionops.bootstrap import (  # noqa: E402
    build_bootstrap_bundle,
    patch_cap_lua_csprng,
    patch_guard_for_systemd,
)
from onionops.cli import build_parser  # noqa: E402
from onionops.cloudinit import generate_cloud_init  # noqa: E402
from onionops.qubes import generate_qubes_kit, render_dom0_policy  # noqa: E402
from onionops.reconcile import FleetSpec  # noqa: E402
from onionops.transport import ProdConfig  # noqa: E402
from onionops.verify_endgame import KEPT_REL_PATHS, verify_endgame_archive  # noqa: E402


class TestBootstrapBundles(unittest.TestCase):
    def test_cap_lua_csprng_patch_replaces_math_random_token(self) -> None:
        raw = (POC_DIR / "front" / "nginx" / "endgame" / "lua" / "cap.lua").read_text(encoding="utf-8")
        patched = patch_cap_lua_csprng(raw)
        self.assertNotIn("random.token(32)", patched)
        self.assertIn("random.bytes(32", patched)
        # Idempotent if already patched
        self.assertEqual(patch_cap_lua_csprng(patched), patched)

    def test_guard_systemd_patch_compiles_cleanly(self) -> None:
        raw = (POC_DIR / "balancer" / "guard.py").read_text(encoding="utf-8")
        patched = patch_guard_for_systemd(raw)
        self.assertIn("--service-manager", patched)
        self.assertIn('systemctl", "restart", "onionbalance.service"', patched)
        compile(patched, "guard_prod.py", "exec")

    def test_front_and_balancer_kits_enforce_production_deltas_and_syntax(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-kits-") as tmp_str:
            out = Path(tmp_str)
            front_info = build_bootstrap_bundle("front", out)
            bal_info = build_bootstrap_bundle("balancer", out)

            self.assertTrue(front_info["cap_lua_csprng_patched"])
            self.assertFalse(bal_info["cap_lua_csprng_patched"])

            for info in (front_info, bal_info):
                tb = Path(info["tarball"])
                self.assertTrue(tb.is_file())
                digest = hashlib.sha256(tb.read_bytes()).hexdigest()
                self.assertEqual(digest, info["sha256"])

                extract_dir = out / f"extract-{info['role']}"
                extract_dir.mkdir()
                with tarfile.open(tb, "r:gz") as tf:
                    names = tf.getnames()
                    for n in names:
                        self.assertFalse(n.endswith((".key", ".gpg", ".asc", "master_address", "TEST_IMAGE")))
                    tf.extractall(extract_dir, filter="data")

                kit_root = extract_dir / f"onionblog-{info['role']}-bootstrap"
                # Verify generated shell scripts pass `bash -n` syntax check
                for sh_name in ("install.sh", "lockdown.sh"):
                    res = subprocess.run(["bash", "-n", str(kit_root / sh_name)], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, f"{sh_name} syntax error: {res.stderr}")

                # Verify generated Python files compile cleanly
                for py_file in kit_root.rglob("*.py"):
                    compile(py_file.read_text(encoding="utf-8"), str(py_file), "exec")

                if info["role"] == "front":
                    torrc_pub = (kit_root / "config" / "front" / "torrc-public.tmpl").read_text(encoding="utf-8")
                    self.assertNotIn("tornet", torrc_pub)
                    self.assertNotIn("TestingTorNetwork", torrc_pub)
                    self.assertIn("DataDirectory /var/lib/poc/tor-public", torrc_pub)
                    self.assertIn("CookieAuthFileGroupReadable 0", torrc_pub)
                    torrc_adm = (kit_root / "config" / "front" / "torrc-admin.tmpl").read_text(encoding="utf-8")
                    self.assertIn("CookieAuthFileGroupReadable 0", torrc_adm)
                    self.assertIn("HiddenServiceDir /run/onion/health-onion", torrc_adm)
                    vg_conf = (kit_root / "config" / "front" / "vanguards.conf").read_text(encoding="utf-8")
                    self.assertIn("num_layer3_guards = 8", vg_conf)
                    self.assertIn("state_file = /var/lib/poc/vanguards.state", vg_conf)
                    self.assertNotIn("enable_bandguards = False", vg_conf)
                    bg_py = (kit_root / "vanguards" / "bandguards.py").read_text(encoding="utf-8")
                    self.assertIn("Tor 0.4.9 HSSR_JOINED race", bg_py)
                    act_unit = (kit_root / "systemd" / "onion-activate.service").read_text(encoding="utf-8")
                    self.assertIn("--slot-seconds 86400", act_unit)
                    self.assertIn("IPAddressDeny=any", act_unit)
                    self.assertTrue((kit_root / "systemd" / "onion-tor-close-proxy.service").is_file())
                    self.assertTrue((kit_root / "app" / "front" / "tor_close_proxy.py").is_file())
                    self.assertTrue((kit_root / "sbin" / "onion-ops-helper").is_file())
                    sshd_cfg = (kit_root / "config" / "front" / "sshd_config").read_text(encoding="utf-8")
                    self.assertIn("PermitRootLogin no", sshd_cfg)
                    self.assertIn("ForceCommand /usr/local/sbin/onion-ops-cmd", sshd_cfg)
                    self.assertIn("HostKey /var/lib/poc/ssh/ssh_host_ed25519_key", sshd_cfg)
                    cap_lua = (kit_root / "endgame" / "cap.lua").read_text(encoding="utf-8")
                    self.assertIn("random.bytes(32", cap_lua)
                    self.assertNotIn("random.token(32)", cap_lua)
                    self.assertIn("ngx.decode_base64", cap_lua)
                    caphtml_lua = (kit_root / "endgame" / "resty" / "caphtml.lua").read_text(encoding="utf-8")
                    self.assertNotIn("blocked_cookies:set(", caphtml_lua)
                    self.assertIn("blockcookies(field", caphtml_lua)
                    nft = (kit_root / "system" / "nftables-strict.conf").read_text(encoding="utf-8")
                    self.assertIn('policy drop;', nft)
                    self.assertIn('meta skuid "debian-tor" accept', nft)
                    self.assertIn('meta skuid "_chrony" udp dport 123 accept', nft)
                    self.assertIn('meta skuid "_chrony" tcp dport 4460 accept', nft)
                    install_sh = (kit_root / "install.sh").read_text(encoding="utf-8")
                    self.assertNotIn("usermod -aG debian-tor www-data", install_sh)
                    self.assertIn("apt-transport-tor", install_sh)
                else:
                    torrc_bal = (kit_root / "config" / "balancer" / "torrc.tmpl").read_text(encoding="utf-8")
                    self.assertNotIn("tornet", torrc_bal)
                    ob_unit = (kit_root / "systemd" / "onionbalance.service").read_text(encoding="utf-8")
                    self.assertNotIn("--is-testnet", ob_unit)
                    self.assertIn("ConditionPathExists=/run/ob/master.key", ob_unit)
                    self.assertTrue((kit_root / "systemd" / "ob-vanguards.service").is_file())
                    self.assertTrue((kit_root / "sbin" / "onion-ops-helper").is_file())
                    bg_py = (kit_root / "vanguards" / "bandguards.py").read_text(encoding="utf-8")
                    self.assertIn("Tor 0.4.9 HSSR_JOINED race", bg_py)
                    sshd_cfg = (kit_root / "config" / "balancer" / "sshd_config").read_text(encoding="utf-8")
                    self.assertIn("PermitRootLogin no", sshd_cfg)
                    self.assertIn("ForceCommand /usr/local/sbin/onion-ops-cmd", sshd_cfg)


class TestQubesAndTailsKit(unittest.TestCase):
    def test_dom0_policy_enforces_ask_on_all_vault_and_sign_bundle_rpcs(self) -> None:
        policy = render_dom0_policy()
        for line in policy.splitlines():
            if line.startswith("onionblog.Vault") or line.startswith("onionblog.SignBundle"):
                self.assertTrue(line.strip().endswith("ask"), f"vault/sign-bundle policy must use ask: {line}")
        self.assertIn("onionblog.*", policy)
        self.assertIn("deny", policy)

    def test_generate_qubes_kit_and_parse_configs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-qubes-") as tmp_str:
            out = Path(tmp_str)
            info = generate_qubes_kit(out)
            self.assertTrue(Path(info["dom0_policy"]).is_file())
            self.assertTrue((out / "sys-whonix" / "40-onionblog-blog-admin.yml").is_file())
            v_stmt = (out / "blog-vault" / "onionblog.VaultSignStatement").read_text(encoding="utf-8")
            self.assertIn("--derive", v_stmt)
            qcfg = ProdConfig.from_file(Path(info["admin_config"]))
            self.assertEqual(qcfg.mode, "qubes")
            self.assertEqual(qcfg.slot_seconds, 86400)
            self.assertEqual(qcfg.admin_timeout_s, 1800)

            tcfg = ProdConfig.from_file(Path(info["tails_config"]))
            self.assertEqual(tcfg.mode, "tails")
            self.assertIsNotNone(tcfg.transfer_dir)

            # Check bash syntax of all generated scripts
            for p in out.rglob("*"):
                if p.is_file() and (p.suffix == ".sh" or p.name.startswith("onionblog.")):
                    first = p.read_text(encoding="utf-8").splitlines()[0]
                    if "bash" in first:
                        res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
                        self.assertEqual(res.returncode, 0, f"{p}: {res.stderr}")
                    elif "python3" in first:
                        compile(p.read_text(encoding="utf-8"), str(p), "exec")


class TestVerifyEndgame(unittest.TestCase):
    def test_verify_identical_and_detect_modified_file(self) -> None:
        kept_dir = POC_DIR / "endgame" / "kept"
        with tempfile.TemporaryDirectory(prefix="test-eg-") as tmp_str:
            tmp = Path(tmp_str)
            good_tar = tmp / "EndGameV3-good.tar.gz"
            with tarfile.open(good_tar, "w:gz") as tf:
                for rel in KEPT_REL_PATHS:
                    tf.add(kept_dir / rel, arcname=f"EndGameV3/{rel}")
            good_sha = hashlib.sha256(good_tar.read_bytes()).hexdigest()

            # N18: unsigned archive must fail closed unless allow_unsigned=True
            res_unsigned = verify_endgame_archive(good_tar, expected_sha256=good_sha)
            self.assertFalse(res_unsigned["gate_passed"])

            res_ok = verify_endgame_archive(good_tar, expected_sha256=good_sha, allow_unsigned=True)
            self.assertTrue(res_ok["gate_passed"])
            self.assertEqual(len(res_ok["changed_files"]), 0)
            self.assertEqual(len(res_ok["identical_files"]), len(KEPT_REL_PATHS))

            # Tamper with lua/cap.lua and ensure diff is caught and gate fails
            bad_tar = tmp / "EndGameV3-bad.tar.gz"
            tampered = tmp / "cap.lua"
            tampered.write_text((kept_dir / "lua/cap.lua").read_text(encoding="utf-8") + "\n-- BACKDOOR\n", encoding="utf-8")
            with tarfile.open(bad_tar, "w:gz") as tf:
                for rel in KEPT_REL_PATHS:
                    src = tampered if rel == "lua/cap.lua" else (kept_dir / rel)
                    tf.add(src, arcname=f"EndGameV3/{rel}")
            bad_sha = hashlib.sha256(bad_tar.read_bytes()).hexdigest()

            res_bad = verify_endgame_archive(bad_tar, expected_sha256=bad_sha, allow_unsigned=True)
            self.assertFalse(res_bad["gate_passed"])
            self.assertEqual(res_bad["changed_files"], ["lua/cap.lua"])
            self.assertIn("BACKDOOR", res_bad["diffs"]["lua/cap.lua"])


class TestSecurityRegressions(unittest.TestCase):
    def test_pow_queue_defaults_false_everywhere(self) -> None:
        spec = FleetSpec.from_file(OPS_DIR / "fleet.example.json")
        self.assertFalse(spec.policy.pow_queue)
        self.assertIn("POW_QUEUE=0", spec.policy.render_front_env())

    def test_h1_and_m1_guard_decider_fork_disjoint_and_unreachable_health(self) -> None:
        if str(POC_DIR / "lib") not in sys.path:
            sys.path.insert(0, str(POC_DIR / "lib"))
        from pocblog.introcheck import Decision, DropDecider

        h_ok = {"selfcheck": "ok", "own_intro_points": ["a", "b", "c"], "recent_intro_points": ["a", "b", "c"]}
        h_lie = {"selfcheck": "ok", "own_intro_points": ["x", "y", "z"], "recent_intro_points": ["a", "b", "c", "x", "y", "z"]}

        # H-1: stale HSDir copy (lower rev with already-seen intro points) must NEVER drop!
        dec_stale = DropDecider(persist_checks=2, window_s=3600)
        self.assertEqual(dec_stale.observe("front1", h_ok, {"a", "b", "c"}, 100.0, rev=2000, blinded_key="bk1"), Decision.KEEP)
        self.assertEqual(dec_stale.observe("front1", h_ok, {"a", "b", "c"}, 160.0, rev=1500, blinded_key="bk1"), Decision.KEEP)
        self.assertEqual(dec_stale.observe("front1", h_ok, {"a", "b", "c"}, 220.0, rev=1500, blinded_key="bk1"), Decision.KEEP)

        # H-1: lower-rev fork with UNSEEN intro points persisting 2 cycles drops even if /status lies
        dec = DropDecider(persist_checks=2, window_s=3600)
        self.assertEqual(dec.observe("front1", h_ok, {"a", "b", "c"}, 100.0, rev=10, blinded_key="bk1"), Decision.KEEP)
        self.assertIn(dec.observe("front1", h_lie, {"x", "y", "z"}, 160.0, rev=9, blinded_key="bk1"), {Decision.KEEP, Decision.ALERT_INTRO_RESET})
        self.assertEqual(dec.observe("front1", h_lie, {"x", "y", "z"}, 220.0, rev=8, blinded_key="bk1"), Decision.DROP_DESCRIPTOR_FORK)

        # H-1: oscillating disjoint sets ({a,b,c} -> {x,y,z} -> {a,b,c}) drops even if /status lies
        dec2 = DropDecider(persist_checks=2, window_s=3600)
        self.assertEqual(dec2.observe("front2", h_ok, {"a", "b", "c"}, 100.0, rev=10, blinded_key="bk1"), Decision.KEEP)
        self.assertEqual(dec2.observe("front2", h_lie, {"x", "y", "z"}, 160.0, rev=11, blinded_key="bk1"), Decision.ALERT_INTRO_RESET)
        self.assertEqual(dec2.observe("front2", h_lie, {"a", "b", "c"}, 220.0, rev=12, blinded_key="bk1"), Decision.DROP_INTRO_ANOMALY)

        # H-1 / M1: honest Tor restart or unreachable health never drops on non-oscillating reset
        dec3 = DropDecider(persist_checks=2, window_s=3600)
        self.assertEqual(dec3.observe("front3", h_ok, {"a", "b", "c"}, 100.0, rev=10, blinded_key="bk1"), Decision.KEEP)
        self.assertEqual(dec3.observe("front3", None, {"x", "y", "z"}, 200.0, rev=11, blinded_key="bk1"), Decision.ALERT_INTRO_RESET)
        self.assertEqual(dec3.observe("front3", None, {"x", "y", "z"}, 260.0, rev=12, blinded_key="bk1"), Decision.ALERT_INTRO_RESET)
        self.assertEqual(dec3.observe("front3", None, {"x", "y", "z"}, 320.0, rev=13, blinded_key="bk1"), Decision.ALERT_INTRO_RESET)
        self.assertEqual(dec3.observe("front3", None, {"x", "y", "z"}, 380.0, rev=14, blinded_key="bk1"), Decision.KEEP)

    def test_n11_narrow_bandguards_patch_allows_only_single_hssr_joined_cell(self) -> None:
        import importlib.util
        import types

        pb_spec = importlib.util.spec_from_file_location("patch_bandguards", POC_DIR / "front" / "patch_bandguards.py")
        assert pb_spec is not None and pb_spec.loader is not None
        pb_mod = importlib.util.module_from_spec(pb_spec)
        pb_spec.loader.exec_module(pb_mod)

        orig = (POC_DIR / "front" / "vanguards" / "upstream" / "src" / "vanguards" / "bandguards.py").read_text(encoding="utf-8")
        patched = pb_mod.patch_bandguards_text(orig)
        compile(patched, "bandguards_patched.py", "exec")

        # Execute patched check_circuit_limits in isolation with stubbed stem/control/logger.
        closed: list[str] = []
        pkg = types.ModuleType("vg_test_pkg")
        pkg.__path__ = []  # type: ignore[attr-defined]
        ctrl_mod = types.ModuleType("vg_test_pkg.control")
        ctrl_mod.try_close_circuit = lambda _c, cid: closed.append(str(cid))  # type: ignore[attr-defined]
        log_mod = types.ModuleType("vg_test_pkg.logger")
        log_mod.plog = lambda *_a, **_kw: None  # type: ignore[attr-defined]
        stem_stub = types.ModuleType("stem")
        sys.modules["vg_test_pkg"] = pkg
        sys.modules["vg_test_pkg.control"] = ctrl_mod
        sys.modules["vg_test_pkg.logger"] = log_mod
        prev_stem = sys.modules.get("stem")
        if prev_stem is None:
            sys.modules["stem"] = stem_stub
        try:
            bg_mod = types.ModuleType("vg_test_pkg.bandguards")
            bg_mod.__package__ = "vg_test_pkg"
            exec(compile(patched, "bandguards_patched.py", "exec"), bg_mod.__dict__)

            class _FakeCtrl:
                def get_info(self, *_a, **_kw):
                    return ""

            bw = bg_mod.BandwidthStats(controller=_FakeCtrl())

            def make_circ(cid: str, purpose: str, hs_state: str, old_hs: str, dropped: int):
                c = bg_mod.BwCircuitStat(cid, is_hs=1)
                c.built = 1
                c.purpose = purpose
                c.hs_state = hs_state
                c.old_purpose = purpose
                c.old_hs_state = old_hs
                c.dropped_read_cells = lambda d=dropped: d
                c.total_bytes = lambda: 1024
                return c

            # M-C: 1 initial dropped cell (<=4 KB) across HSSR_CONNECTING -> HSSR_JOINED: NOT closed,
            # AND bumps dropped_cells_allowed to 1 so subsequent bandwidth events at count==1 stay open!
            c101 = make_circ("101", "HS_SERVICE_REND", "HSSR_JOINED", "HSSR_CONNECTING", 1)
            bw.check_circuit_limits(c101)
            self.assertEqual(closed, [])
            self.assertEqual(c101.dropped_cells_allowed, 1)

            # Event 2 on same circuit 101: traffic continues (64 KB transferred), cumulative dropped still == 1 -> STAYS OPEN!
            c101.total_bytes = lambda: 65536
            bw.check_circuit_limits(c101)
            self.assertEqual(closed, [])

            # Event 3 on same circuit 101: a 2nd dropped cell arrives (cumulative dropped == 2) -> CLOSED!
            c101.dropped_read_cells = lambda: 2
            bw.check_circuit_limits(c101)
            self.assertEqual(closed, ["101"])

            # L-2: 1 dropped cell whose FIRST occurrence is late in life (>4 KB transferred): CLOSED!
            c104 = make_circ("104", "HS_SERVICE_REND", "HSSR_JOINED", "HSSR_CONNECTING", 1)
            c104.total_bytes = lambda: 65536
            bw.check_circuit_limits(c104)
            self.assertEqual(closed, ["101", "104"])

            # 2 dropped cells on HSSR_JOINED: CLOSED!
            bw.check_circuit_limits(make_circ("102", "HS_SERVICE_REND", "HSSR_JOINED", "HSSR_CONNECTING", 2))
            self.assertEqual(closed, ["101", "104", "102"])

            # 1 dropped cell on HS_SERVICE_INTRO HSSI_ESTABLISHED: CLOSED!
            bw.check_circuit_limits(make_circ("103", "HS_SERVICE_INTRO", "HSSI_ESTABLISHED", "HSSI_CONNECTING", 1))
            self.assertEqual(closed, ["101", "104", "102", "103"])
        finally:
            for k in ("vg_test_pkg", "vg_test_pkg.control", "vg_test_pkg.logger"):
                sys.modules.pop(k, None)
            if prev_stem is None:
                sys.modules.pop("stem", None)

    def test_n1_n16_random_lua_checks_rand_bytes_return(self) -> None:
        rnd = (POC_DIR / "endgame" / "vendor-lua" / "resty" / "random.lua").read_text(encoding="utf-8")
        self.assertIn("if C.RAND_bytes(s, len) ~= 1 then", rnd)
        site = (POC_DIR / "front" / "nginx" / "endgame" / "site.conf").read_text(encoding="utf-8")
        self.assertIn("limit_req_zone $dcap_token zone=capcookie", site)
        self.assertIn("parse_canonical_dcap", site)
        self.assertIn("endgame_ban_authenticated_dcap", site)
        self.assertIn("endgame_consume_dcap", site)
        self.assertIn("consumed_challenges", site)
        self.assertIn("flush_expired(0)", site)
        self.assertIn("init_worker_by_lua_block", site)
        self.assertIn("safe_add(", site)
        self.assertIn("unix:/run/onion/closecircuit.sock", site)
        self.assertIn("limit_req_log_level info;", site)
        self.assertNotIn("tor-public.authcookie", site)
        ngx = (POC_DIR / "front" / "nginx" / "endgame" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn("lua_shared_dict blocked_cookies 64m;", ngx)
        self.assertIn("lua_shared_dict consumed_challenges 64m;", ngx)
        self.assertIn("client_max_body_size 2k;", ngx)
        self.assertIn("client_body_buffer_size 2k;", ngx)

    def test_ha_lc_policy_render_only_and_zero_dns_egress(self) -> None:
        # H-A: front ops_helper never restarts onion-prepare.service; uses prepare.py --render-only + reload
        foh = (POC_DIR / "front" / "ops_helper.py").read_text(encoding="utf-8")
        self.assertNotIn("restart\", \"onion-prepare", foh)
        self.assertIn("--render-only", foh)
        self.assertIn("systemctl\", \"reload\", \"onion-tor-public.service\"", foh)
        # H-A + L-C: bootstrap kit has ENDGAME_FILTER=on in default front.env, Wants= on sshd/tor-admin,
        # and ZERO port 53 DNS rules in strict nftables.
        with tempfile.TemporaryDirectory(prefix="test-ha-lc-") as tmp_str:
            res = build_bootstrap_bundle("front", Path(tmp_str))
            with tarfile.open(res["tarball"], "r:gz") as tf:
                def _read(rel: str) -> str:
                    m = tf.extractfile(f"onionblog-front-bootstrap/{rel}")
                    assert m is not None, f"missing {rel}"
                    return m.read().decode("utf-8")

                self.assertIn("ENDGAME_FILTER=on", _read("config/front.env"))
                sshd_unit = _read("systemd/onion-sshd.service")
                self.assertIn("Wants=onion-prepare.service", sshd_unit)
                self.assertNotIn("Requires=onion-prepare.service", sshd_unit)
                self.assertNotIn("dport 53", _read("system/nftables-strict.conf"))
                self.assertIn("# onionblog-nts-pin", _read("install.sh"))

    def test_m3_compromised_latch_blocks_all_balancer_ops_except_move_target(self) -> None:
        from onionops.fleet import assert_balancer_not_latched

        class _FakeTransport:
            def __init__(self, state: dict[str, bytes]) -> None:
                self._state = state

            def read_admin_file(self, rel_path: str) -> bytes | None:
                return self._state.get(rel_path)

        latched = _FakeTransport({"state/balancer_status": b"compromised\n"})
        with self.assertRaises(PermissionError):
            assert_balancer_not_latched(latched, "balancer")  # type: ignore[arg-type]

        in_move = _FakeTransport({"state/balancer_status": b"compromised\n", "state/move_target": b"balancer-b\n"})
        with self.assertRaises(PermissionError):
            assert_balancer_not_latched(in_move, "balancer")  # type: ignore[arg-type]
        # Allowed strictly for the recorded move_target:
        assert_balancer_not_latched(in_move, "balancer-b")  # type: ignore[arg-type]

    def test_m4_qubes_direct_build_to_sign_and_exact_write_path(self) -> None:
        pol = render_dom0_policy()
        self.assertIn("onionblog.BuildFetchTar", pol)
        self.assertIn("blog-sign   blog-build  allow", pol)
        self.assertIn("+address_txt_asc", pol)
        self.assertIn("onionblog.BuildWriteFile               *                @anyvm        @anyvm        deny", pol)

    def test_m6_front_set_policy_merges_correct_front_env_path(self) -> None:
        import io
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location("front_ops_helper", POC_DIR / "front" / "ops_helper.py")
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory(prefix="test-front-pol-") as tmp_str:
            etc_dir = Path(tmp_str) / "etc" / "onionblog"
            etc_dir.mkdir(parents=True)
            env_file = etc_dir / "front.env"
            env_file.write_text("INTRO_DOS=1\nPOW_QUEUE=0\nSLOT_SECONDS=86400\nVANGUARDS=1\n", encoding="utf-8")

            orig_path = mod.Path
            def fake_path(p: str):
                if p.startswith("/etc/onionblog"):
                    return orig_path(str(etc_dir) + p[len("/etc/onionblog"):])
                if p == "/run/onion/supervisor.sock":
                    return env_file  # pretend container mode so systemctl isn't called on host
                return orig_path(p)

            payload = json.dumps({"POW_QUEUE": True, "INTRO_DOS": True, "VANGUARDS": True})
            with mock.patch.object(mod, "Path", side_effect=fake_path), \
                 mock.patch.object(mod, "_is_container_mode", return_value=True), \
                 mock.patch.object(mod.os, "fchown", return_value=None), \
                 mock.patch.object(mod.sys, "stdin", io.StringIO(payload)):
                rc = mod._cmd_set_policy()
            self.assertEqual(rc, 0)
            after = env_file.read_text(encoding="utf-8")
            self.assertIn("POW_QUEUE=1", after)
            self.assertIn("SLOT_SECONDS=86400", after)
            self.assertIn("ENDGAME_FILTER=on", after)

    def test_l6_l7_balancer_rejects_duplicate_onions_and_corrupt_dropped_json(self) -> None:
        import io
        import importlib.util
        from unittest import mock

        if str(POC_DIR / "lib") not in sys.path:
            sys.path.insert(0, str(POC_DIR / "lib"))
        spec = importlib.util.spec_from_file_location("bal_ops_helper_l67", POC_DIR / "balancer" / "ops_helper.py")
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory(prefix="test-bal-l67-") as tmp_str:
            tmp = Path(tmp_str)
            persist = tmp / "persist"
            run_ob = tmp / "run_ob"
            persist.mkdir()
            run_ob.mkdir()
            orig_path = mod.Path
            def fake_path(p: str):
                if p.startswith("/var/lib/poc"):
                    return orig_path(str(persist) + p[len("/var/lib/poc"):])
                if p.startswith("/run/ob"):
                    return orig_path(str(run_ob) + p[len("/run/ob"):])
                return orig_path(p)

            dup_inst = "a" * 56 + ".onion"
            p_dup = json.dumps({
                "fronts": [
                    {"name": "front1", "instance": dup_inst, "health": ""},
                    {"name": "front2", "instance": dup_inst, "health": ""},
                ]
            })
            with mock.patch.object(mod, "Path", side_effect=fake_path), \
                 mock.patch.object(mod.sys, "stdin", io.StringIO(p_dup)):
                self.assertEqual(mod._cmd_update_fronts(), 2)

            # L-7: corrupt dropped.json must fail closed (rc=2) without wiping the file!
            (persist / "dropped.json").write_text("{corrupt-json", encoding="utf-8")
            p_ok = json.dumps({"fronts": [{"name": "front1", "instance": dup_inst, "health": ""}]})
            with mock.patch.object(mod, "Path", side_effect=fake_path), \
                 mock.patch.object(mod.sys, "stdin", io.StringIO(p_ok)):
                self.assertEqual(mod._cmd_update_fronts(), 2)
            self.assertEqual((persist / "dropped.json").read_text(encoding="utf-8"), "{corrupt-json")

    def test_n2_balancer_update_fronts_preserves_dropped_and_excludes_from_config(self) -> None:
        import io
        import importlib.util
        from unittest import mock

        if str(POC_DIR / "lib") not in sys.path:
            sys.path.insert(0, str(POC_DIR / "lib"))
        spec = importlib.util.spec_from_file_location("bal_ops_helper", POC_DIR / "balancer" / "ops_helper.py")
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory(prefix="test-bal-helper-") as tmp_str:
            tmp = Path(tmp_str)
            persist = tmp / "persist"
            run_ob = tmp / "run_ob"
            persist.mkdir()
            run_ob.mkdir()
            f1 = "a" * 56 + ".onion"
            f2_old = "b" * 56 + ".onion"
            f2_new = "c" * 56 + ".onion"
            (persist / "dropped.json").write_text(
                json.dumps([{"name": "front2", "instance": f2_old, "reason": "DROP_DESCRIPTOR_FORK"}]),
                encoding="utf-8",
            )

            orig_path = mod.Path
            def fake_path(p: str):
                if p.startswith("/var/lib/poc"):
                    return orig_path(str(persist) + p[len("/var/lib/poc"):])
                if p.startswith("/run/ob"):
                    return orig_path(str(run_ob) + p[len("/run/ob"):])
                return orig_path(p)

            payload = json.dumps({
                "fronts": [
                    {"name": "front1", "instance": f1, "health": ""},
                    {"name": "front2", "instance": f2_old, "health": ""},
                ],
                "clear_names": [],
            })
            with mock.patch.object(mod, "Path", side_effect=fake_path), \
                 mock.patch.object(mod.os, "fchown", return_value=None), \
                 mock.patch.object(mod.sys, "stdin", io.StringIO(payload)):
                rc = mod._cmd_update_fronts()
            self.assertEqual(rc, 0)
            cfg_txt = (run_ob / "config.yaml").read_text(encoding="utf-8")
            self.assertIn(f1, cfg_txt)
            self.assertNotIn(f2_old, cfg_txt)
            dropped_after = json.loads((persist / "dropped.json").read_text(encoding="utf-8"))
            self.assertEqual(len(dropped_after), 1)

            # Now clear front2 ONLY when explicitly in clear_names AND instance changed
            payload2 = json.dumps({
                "fronts": [
                    {"name": "front1", "instance": f1, "health": ""},
                    {"name": "front2", "instance": f2_new, "health": ""},
                ],
                "clear_names": ["front2"],
            })
            with mock.patch.object(mod, "Path", side_effect=fake_path), \
                 mock.patch.object(mod.os, "fchown", return_value=None), \
                 mock.patch.object(mod.sys, "stdin", io.StringIO(payload2)):
                rc2 = mod._cmd_update_fronts()
            self.assertEqual(rc2, 0)
            cfg_txt2 = (run_ob / "config.yaml").read_text(encoding="utf-8")
            self.assertIn(f2_new, cfg_txt2)
            self.assertEqual(json.loads((persist / "dropped.json").read_text(encoding="utf-8")), [])

    def test_c4_n2_symlink_rejected_in_front_and_balancer_helpers(self) -> None:
        import importlib.util
        import os
        from unittest import mock

        # 1. Front _write_health_auth must refuse a symlinked authorized_clients dir
        fspec = importlib.util.spec_from_file_location("front_ops_helper_n2", POC_DIR / "front" / "ops_helper.py")
        assert fspec is not None and fspec.loader is not None
        fmod = importlib.util.module_from_spec(fspec)
        fspec.loader.exec_module(fmod)

        with tempfile.TemporaryDirectory(prefix="test-n2-front-") as tmp_str:
            tmp = Path(tmp_str)
            run_onion = tmp / "run_onion"
            health_dir = run_onion / "health-onion"
            victim = tmp / "victim"
            health_dir.mkdir(parents=True)
            victim.mkdir()
            (health_dir / "authorized_clients").symlink_to(victim)

            orig_open = fmod.os.open
            def fake_open(path, flags, *args, **kwargs):
                if path == "/run/onion":
                    return orig_open(str(run_onion), flags, *args, **kwargs)
                return orig_open(path, flags, *args, **kwargs)

            uid = os.getuid()
            gid = os.getgid()
            var_poc = tmp / "var_poc"
            var_poc.mkdir()
            orig_path = fmod.Path
            def fake_fpath(p: str):
                if p.startswith("/var/lib/poc"):
                    return orig_path(str(var_poc) + p[len("/var/lib/poc"):])
                return orig_path(p)

            orig_fstat = os.fstat
            with mock.patch.object(fmod, "Path", side_effect=fake_fpath), \
                 mock.patch.object(fmod.pwd, "getpwnam", return_value=mock.MagicMock(pw_uid=uid)), \
                 mock.patch.object(fmod.grp, "getgrnam", return_value=mock.MagicMock(gr_gid=gid)), \
                 mock.patch.object(fmod.os, "fchown", return_value=None), \
                 mock.patch.object(fmod.os, "open", side_effect=fake_open), \
                 mock.patch.object(fmod.os, "fstat", side_effect=lambda fd: mock.MagicMock(st_mode=orig_fstat(fd).st_mode, st_uid=0)):
                with self.assertRaises(OSError):
                    fmod._write_health_auth("descriptor:x25519:" + "A" * 52)
            self.assertEqual(list(victim.iterdir()), [])

        # 2. Balancer _open_health_auth_dir_fd must refuse a symlinked health-client-auth dir
        if str(POC_DIR / "lib") not in sys.path:
            sys.path.insert(0, str(POC_DIR / "lib"))
        bspec = importlib.util.spec_from_file_location("bal_ops_helper_n2", POC_DIR / "balancer" / "ops_helper.py")
        assert bspec is not None and bspec.loader is not None
        bmod = importlib.util.module_from_spec(bspec)
        bspec.loader.exec_module(bmod)

        with tempfile.TemporaryDirectory(prefix="test-n2-bal-") as tmp_str:
            tmp = Path(tmp_str)
            var_dir = tmp / "var_poc"
            victim = tmp / "victim"
            var_dir.mkdir()
            victim.mkdir()
            (var_dir / "health-client-auth").symlink_to(victim)

            orig_open = bmod.os.open
            orig_bfstat = os.fstat
            def fake_bopen(path, flags, *args, **kwargs):
                if path == "/var/lib/poc":
                    return orig_open(str(var_dir), flags, *args, **kwargs)
                return orig_open(path, flags, *args, **kwargs)

            uid = os.getuid()
            gid = os.getgid()
            with mock.patch.object(bmod.os, "open", side_effect=fake_bopen), \
                 mock.patch.object(bmod.os, "fstat", side_effect=lambda fd: mock.MagicMock(st_mode=orig_bfstat(fd).st_mode, st_uid=0)):
                with self.assertRaises(OSError):
                    bmod._open_health_auth_dir_fd(uid, gid)
            self.assertEqual(list(victim.iterdir()), [])

        # 3. Bootstrap front prepare.py uses O_NOFOLLOW dir_fd replace and root-owned ssh host key dir
        with tempfile.TemporaryDirectory(prefix="test-n2-prep-") as tmp_str:
            out = Path(tmp_str)
            info = build_bootstrap_bundle("front", out)
            ext = out / "ext"
            ext.mkdir()
            with tarfile.open(info["tarball"], "r:gz") as tf:
                tf.extractall(ext, filter="data")
            kit_root = next(ext.iterdir())
            prep = (kit_root / "app" / "front" / "prepare.py").read_text(encoding="utf-8")
            install_sh = (kit_root / "install.sh").read_text(encoding="utf-8")
            self.assertIn("_atomic_write_run_file", prep)
            self.assertIn("src_dir_fd=run_fd, dst_dir_fd=run_fd", prep)
            self.assertIn('PERSIST / "ssh" / "ssh_host_ed25519_key"', prep)
            self.assertIn("O_NOFOLLOW", prep)
            self.assertIn('"$_nts_pinned" -eq 0', install_sh)

    def test_c4_low3_tails_requires_pinned_keys_and_emits_pin_script(self) -> None:
        import os
        from onionops.transport import ProdConfig, ProdTransport

        with tempfile.TemporaryDirectory(prefix="test-tails-pin-") as tmp_str:
            tmp = Path(tmp_str)
            admin_home = tmp / "admin"
            xfer = tmp / "xfer"
            admin_home.mkdir()
            xfer.mkdir()
            # Plant unpinned keys on transfer USB — must be ignored/refused!
            (xfer / "identity.gpg").write_bytes(b"untrusted-usb-id")
            (xfer / "content.gpg").write_bytes(b"untrusted-usb-content")

            tr = ProdTransport(ProdConfig(mode="tails", admin_home=admin_home, transfer_dir=xfer))
            with self.assertRaises(FileNotFoundError):
                tr.vault_export_identity_pub()
            with self.assertRaises(FileNotFoundError):
                tr.sign_export_content_pub()

            # Once pinned into <admin_home>/keys/, exports succeed using the pinned copies
            keys_dir = admin_home / "keys"
            keys_dir.mkdir()
            (keys_dir / "identity.gpg").write_bytes(b"pinned-id-pub")
            (keys_dir / "content.gpg").write_bytes(b"pinned-content-pub")
            self.assertEqual(tr.vault_export_identity_pub(), b"pinned-id-pub")
            self.assertEqual(tr.sign_export_content_pub(), b"pinned-content-pub")

            # generate_qubes_kit also emits tails/pin-keys.sh (0755)
            kit_out = tmp / "qkit"
            generate_qubes_kit(kit_out)
            pin_script = kit_out / "tails" / "pin-keys.sh"
            self.assertTrue(pin_script.is_file())
            self.assertTrue(os.access(pin_script, os.X_OK))
            self.assertIn("gpg --show-keys --with-fingerprint", pin_script.read_text(encoding="utf-8"))

    def test_c5_m1_and_l2_prepare_py_rejects_symlink_and_skips_fifo_and_hardlink(self) -> None:
        import importlib.util
        import os
        import stat as statmod

        with tempfile.TemporaryDirectory(prefix="test-c5-prep-") as tmp_str:
            out = Path(tmp_str)
            info = build_bootstrap_bundle("front", out)
            ext = out / "ext"
            ext.mkdir()
            with tarfile.open(info["tarball"], "r:gz") as tf:
                tf.extractall(ext, filter="data")
            kit_root = next(ext.iterdir())
            prep_path = kit_root / "app" / "front" / "prepare.py"
            spec = importlib.util.spec_from_file_location("gen_front_prepare", prep_path)
            assert spec is not None and spec.loader is not None
            prep_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(prep_mod)

            uid, gid = os.getuid(), os.getgid()

            # 1. C5-M1: ensure_dir must fail closed on a symlinked authorized_clients dir
            admin_onion = out / "admin-onion"
            victim = out / "victim_dir"
            admin_onion.mkdir(mode=0o700)
            victim.mkdir(mode=0o755)
            os.chmod(victim, 0o755)
            (admin_onion / "authorized_clients").symlink_to(victim)
            with self.assertRaises(OSError):
                prep_mod.ensure_dir(admin_onion / "authorized_clients", uid, gid, 0o700)
            self.assertEqual(statmod.S_IMODE(victim.stat().st_mode), 0o755)

            # 2. C5-L2: chown_tree must not hang on a FIFO and must skip hardlinks (st_nlink > 1)
            tree = out / "tor-tree"
            tree.mkdir(mode=0o700)
            os.mkfifo(tree / "hang.fifo")
            ext_target = out / "hardlink_target"
            ext_target.write_text("sensitive", encoding="utf-8")
            os.chmod(ext_target, 0o644)
            os.link(ext_target, tree / "hardlinked")
            normal = tree / "normal.txt"
            normal.write_text("ok", encoding="utf-8")
            os.chmod(normal, 0o644)

            prep_mod.chown_tree(tree, uid, gid, 0o700, 0o600)
            # Hardlink target mode must remain untouched (0o644), normal file becomes 0o600
            self.assertEqual(statmod.S_IMODE(ext_target.stat().st_mode), 0o644)
            self.assertEqual(statmod.S_IMODE(normal.stat().st_mode), 0o600)

            # 3. Structural checks: root-only tmpfs, tor-auth cookie paths, TimeoutStartSec, sysctl hardlinks
            install_sh = (kit_root / "install.sh").read_text(encoding="utf-8")
            self.assertIn("mode=0755,uid=0,gid=0", install_sh)
            self.assertIn("/etc/onionblog/systemd-mode", install_sh)
            unit_txt = (kit_root / "systemd" / "onion-prepare.service").read_text(encoding="utf-8")
            self.assertIn("TimeoutStartSec=120", unit_txt)
            sysctl_txt = (kit_root / "system" / "99-onion-hardening.conf").read_text(encoding="utf-8")
            self.assertIn("fs.protected_hardlinks = 1", sysctl_txt)
            torrc_pub = (kit_root / "config" / "front" / "torrc-public.tmpl").read_text(encoding="utf-8")
            self.assertIn("/run/onion/tor-auth/tor-public.authcookie", torrc_pub)
            nginx_cfg = (kit_root / "endgame" / "nginx.conf").read_text(encoding="utf-8")
            self.assertIn("pid /run/nginx/nginx.pid;", nginx_cfg)
            sshd_cfg = (kit_root / "config" / "front" / "sshd_config").read_text(encoding="utf-8")
            self.assertIn("PidFile /run/sshd/sshd.pid", sshd_cfg)

    def test_c5_m2_and_l3_balancer_ensure_config_overwrites_planted_yaml(self) -> None:
        import importlib.util
        import os
        from unittest import mock

        if str(POC_DIR / "lib") not in sys.path:
            sys.path.insert(0, str(POC_DIR / "lib"))
        spec = importlib.util.spec_from_file_location("bal_ops_helper_c5", POC_DIR / "balancer" / "ops_helper.py")
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory(prefix="test-c5-bal-") as tmp_str:
            tmp = Path(tmp_str)
            persist = tmp / "persist"
            run_ob = tmp / "run_ob"
            etc_ob = tmp / "etc_ob"
            persist.mkdir()
            run_ob.mkdir()
            etc_ob.mkdir()

            legit = "a" * 56 + ".onion"
            rogue = "z" * 56 + ".onion"
            (persist / "fronts.json").write_text(
                json.dumps([{"name": "front1", "instance": legit, "health": ""}]),
                encoding="utf-8",
            )
            (persist / "dropped.json").write_text("[]\n", encoding="utf-8")
            # Attacker pre-plants a rogue config.yaml in /run/ob
            (run_ob / "config.yaml").write_text(f"services:\n  - instances:\n      - address: {rogue[:-6]}\n", encoding="utf-8")

            orig_path = mod.Path
            def fake_path(p: str):
                if p.startswith("/var/lib/poc"):
                    return orig_path(str(persist) + p[len("/var/lib/poc"):])
                if p.startswith("/run/ob"):
                    return orig_path(str(run_ob) + p[len("/run/ob"):])
                if p.startswith("/etc/onionblog"):
                    return orig_path(str(etc_ob) + p[len("/etc/onionblog"):])
                return orig_path(p)

            with mock.patch.object(mod, "Path", side_effect=fake_path), \
                 mock.patch.object(mod.os, "fchown", return_value=None):
                rc = mod._cmd_ensure_config()
            self.assertEqual(rc, 0)
            rendered = (run_ob / "config.yaml").read_text(encoding="utf-8")
            self.assertIn(legit[:-6], rendered)
            self.assertNotIn(rogue[:-6], rendered)

            # C5-L3: systemd-mode marker forces _is_container_mode() -> False even if a regular file is planted
            (etc_ob / "systemd-mode").write_text("systemd\n", encoding="utf-8")
            (run_ob / "supervisor.sock").write_text("fake-not-a-socket", encoding="utf-8")
            with mock.patch.object(mod, "Path", side_effect=fake_path):
                self.assertFalse(mod._is_container_mode())
            # Without marker, a regular file at supervisor.sock is STILL rejected (must be S_ISSOCK & uid 0)
            (etc_ob / "systemd-mode").unlink()
            orig_lstat = os.lstat
            with mock.patch.object(mod, "Path", side_effect=fake_path), \
                 mock.patch.object(mod.os, "lstat", side_effect=lambda p: orig_lstat(str(run_ob / "supervisor.sock")) if p == "/run/ob/supervisor.sock" else orig_lstat(p)):
                self.assertFalse(mod._is_container_mode())

    def test_c6_m1_l2_l3_hostname_symlink_never_leaked_and_hardening_present(self) -> None:
        import importlib.util
        import os
        import stat as statmod

        if str(POC_DIR / "lib") not in sys.path:
            sys.path.insert(0, str(POC_DIR / "lib"))
        from pocblog.safefs import read_onion_hostname_safe

        hspec = importlib.util.spec_from_file_location("front_health_c6", POC_DIR / "front" / "health.py")
        assert hspec is not None and hspec.loader is not None
        hmod = importlib.util.module_from_spec(hspec)
        hspec.loader.exec_module(hmod)

        espec = importlib.util.spec_from_file_location("front_eg_c6", POC_DIR / "front" / "endgame_helper.py")
        assert espec is not None and espec.loader is not None
        emod = importlib.util.module_from_spec(espec)
        espec.loader.exec_module(emod)

        ospec = importlib.util.spec_from_file_location("front_ops_c6", POC_DIR / "front" / "ops_helper.py")
        assert ospec is not None and ospec.loader is not None
        omod = importlib.util.module_from_spec(ospec)
        ospec.loader.exec_module(omod)

        with tempfile.TemporaryDirectory(prefix="test-c6-m1-") as tmp_str:
            tmp = Path(tmp_str)
            run_onion = tmp / "run_onion"
            inst = run_onion / "instance"
            site = tmp / "site"
            inst.mkdir(parents=True)
            site.mkdir()

            secret = tmp / "secrets.conf"
            secret.write_text("KEY=deadbeef\nSALT=1234\nMASTER_KEY=cafebabe\n", encoding="utf-8")
            os.chmod(secret, 0o600)

            # 1. Symlinked hostname -> secrets.conf must return "" across ALL 4 readers!
            hn = inst / "hostname"
            hn.symlink_to(secret)
            self.assertEqual(read_onion_hostname_safe(hn, require_root_grandparent=False), "")
            payload = hmod.build_status_payload(
                selfcheck_path=run_onion / "missing.json",
                hostname_path=hn,
                site_dir=site,
            )
            self.assertEqual(payload["instance_address"], "")
            self.assertEqual(emod.read_host(hn), "")
            self.assertEqual(omod._read_onion_hostname_safe(hn, require_root_grandparent=False), "")

            # 2. Non-v3 instance_address injected into selfcheck.json is also rejected by health.py
            sc_json = run_onion / "selfcheck.json"
            sc_json.write_text(json.dumps({"instance_address": "KEY=deadbeef", "selfcheck": "ok", "own_read_ok": True}), encoding="utf-8")
            p2 = hmod.build_status_payload(selfcheck_path=sc_json, hostname_path=hn, site_dir=site)
            self.assertEqual(p2["instance_address"], "")
            self.assertTrue(p2["own_read_ok"])

            # 3. FIFO at hostname returns "" immediately without hanging
            hn.unlink()
            os.mkfifo(hn)
            self.assertEqual(read_onion_hostname_safe(hn, require_root_grandparent=False), "")

            # 4. Valid regular v3 onion file succeeds
            hn.unlink()
            valid = "a" * 56 + ".onion"
            hn.write_text(valid + "\n", encoding="utf-8")
            self.assertEqual(read_onion_hostname_safe(hn, require_root_grandparent=False), valid)
            self.assertEqual(omod._read_onion_hostname_safe(hn, require_root_grandparent=False), valid)

            # 5. Kit hardening checks: C6-M1 systemd isolation, C6-L2 recreate_if_bad, C6-L3 RuntimeDirectory, C6-I1 zero 1775
            info = build_bootstrap_bundle("front", tmp / "kit_out")
            ext = tmp / "kit_ext"
            ext.mkdir()
            with tarfile.open(info["tarball"], "r:gz") as tf:
                tf.extractall(ext, filter="data")
            kit_root = next(ext.iterdir())
            health_u = (kit_root / "systemd" / "onion-health.service").read_text(encoding="utf-8")
            sc_u = (kit_root / "systemd" / "onion-selfcheck.service").read_text(encoding="utf-8")
            sshd_u = (kit_root / "systemd" / "onion-sshd.service").read_text(encoding="utf-8")
            lockdown = (kit_root / "lockdown.sh").read_text(encoding="utf-8")
            install_sh = (kit_root / "install.sh").read_text(encoding="utf-8")
            for u in (health_u, sc_u):
                self.assertIn("ProtectSystem=strict", u)
                self.assertIn("InaccessiblePaths=/var/lib/poc/ssh /run/onion/endgame", u)
            self.assertIn("RuntimeDirectory=sshd", sshd_u)
            self.assertIn("RuntimeDirectoryPreserve=yes", sshd_u)
            self.assertIn("install -d -m 0755 -o root -g root /run/sshd", lockdown)
            self.assertNotIn("mode=1775", install_sh)

            # C6-L2: ensure_dir(..., recreate_if_bad=True) unlinks symlink and creates real dir without touching victim
            pspec = importlib.util.spec_from_file_location("gen_prep_c6", kit_root / "app" / "front" / "prepare.py")
            assert pspec is not None and pspec.loader is not None
            pmod = importlib.util.module_from_spec(pspec)
            pspec.loader.exec_module(pmod)
            adm = tmp / "adm_l2"
            vic = tmp / "vic_l2"
            adm.mkdir(mode=0o700)
            vic.mkdir(mode=0o755)
            os.chmod(vic, 0o755)
            ac = adm / "authorized_clients"
            ac.symlink_to(vic)
            pmod.ensure_dir(ac, os.getuid(), os.getgid(), 0o700, recreate_if_bad=True)
            self.assertFalse(ac.is_symlink())
            self.assertTrue(ac.is_dir())
            self.assertEqual(statmod.S_IMODE(vic.stat().st_mode), 0o755)

    def test_c7_h1_m1_l1_selfcheck_runs_and_all_python_files_parse_and_resolve_pocblog(self) -> None:
        import ast
        import importlib
        import importlib.util
        import os
        import types
        from unittest import mock

        repo_root = OPS_DIR.parent
        if str(POC_DIR / "lib") not in sys.path:
            sys.path.insert(0, str(POC_DIR / "lib"))

        # 1. C7-M1: AST-parse EVERY Python file across poc/, ops/, and poc-live/ (excluding upstream vendor tests)
        py_files: list[Path] = []
        for base in (repo_root / "poc", repo_root / "ops", repo_root / "poc-live"):
            for p in sorted(base.rglob("*.py")):
                if "upstream" in p.parts or "__pycache__" in p.parts:
                    continue
                py_files.append(p)
        self.assertGreater(len(py_files), 30)

        # 2. C7-H1 & C7-L1: Verify every `from pocblog.<mod> import <name>` resolves AND run selfcheck.py --once!
        stem_mod = types.ModuleType("stem")
        stem_ctrl = types.ModuleType("stem.control")
        stem_ctrl.Controller = mock.MagicMock()
        stem_ctrl.EventType = mock.MagicMock()
        stem_desc = types.ModuleType("stem.descriptor")
        stem_hs = types.ModuleType("stem.descriptor.hidden_service")
        stem_hs.HiddenServiceDescriptorV3 = mock.MagicMock()
        stubs = {
            "stem": stem_mod,
            "stem.control": stem_ctrl,
            "stem.descriptor": stem_desc,
            "stem.descriptor.hidden_service": stem_hs,
            "cryptography": types.ModuleType("cryptography"),
            "cryptography.hazmat": types.ModuleType("cryptography.hazmat"),
            "cryptography.hazmat.primitives": types.ModuleType("cryptography.hazmat.primitives"),
            "cryptography.hazmat.primitives.serialization": mock.MagicMock(),
            "cryptography.hazmat.primitives.asymmetric": types.ModuleType("cryptography.hazmat.primitives.asymmetric"),
            "cryptography.hazmat.primitives.asymmetric.x25519": mock.MagicMock(),
            "cryptography.hazmat.primitives.asymmetric.ed25519": mock.MagicMock(),
            "cryptography.hazmat.primitives.ciphers": types.ModuleType("cryptography.hazmat.primitives.ciphers"),
            "cryptography.hazmat.primitives.ciphers.aead": mock.MagicMock(),
        }
        with mock.patch.dict(sys.modules, stubs):
            for p in py_files:
                src = p.read_text(encoding="utf-8")
                tree = ast.parse(src, filename=str(p))
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("pocblog"):
                        mod = importlib.import_module(node.module)
                        for alias in node.names:
                            if alias.name == "*":
                                continue
                            self.assertTrue(
                                hasattr(mod, alias.name),
                                f"{p}: `{node.module}` has no attribute `{alias.name}`",
                            )

            sc_spec = importlib.util.spec_from_file_location("front_selfcheck_c7", POC_DIR / "front" / "selfcheck.py")
            assert sc_spec is not None and sc_spec.loader is not None
            sc_mod = importlib.util.module_from_spec(sc_spec)
            sc_spec.loader.exec_module(sc_mod)

            with tempfile.TemporaryDirectory(prefix="test-c7-sc-") as tmp_str:
                tmp = Path(tmp_str)
                inst = tmp / "run_onion" / "instance"
                inst.mkdir(parents=True)
                secret = tmp / "secrets.conf"
                secret.write_text("KEY=deadbeef\n", encoding="utf-8")
                os.chmod(secret, 0o600)
                hn = inst / "hostname"
                hn.symlink_to(secret)
                out_json = tmp / "selfcheck.json"
                out_log = tmp / "selfcheck.log"

                rc = sc_mod.main([
                    "--once",
                    "--hostname", str(hn),
                    "--out", str(out_json),
                    "--log", str(out_log),
                ])
                self.assertEqual(rc, 0)
                data = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(data["instance_address"], "")
                self.assertIs(data["own_read_ok"], False)
                self.assertEqual(data["selfcheck"], "unknown")

    def test_c8_c1_ssh_option_injection_refused_in_transport_and_register_fronts(self) -> None:
        from unittest import mock
        from onionops.fleet import register_fronts
        from onionops.transport import ProdConfig, ProdTransport, validate_ssh_dest

        # 1. Transport-level allowlist rejects leading dashes & option-injection payloads
        with self.assertRaises(ValueError):
            validate_ssh_dest("-oProxyCommand=id")
        with self.assertRaises(ValueError):
            validate_ssh_dest("front1", user="-oProxyCommand=id")
        self.assertEqual(validate_ssh_dest("front1"), "front1")
        self.assertEqual(validate_ssh_dest("front1", "inbox"), "inbox@front1")

        with tempfile.TemporaryDirectory(prefix="test-c8-c1-") as tmp_str:
            tr = ProdTransport(ProdConfig(mode="qubes", admin_home=Path(tmp_str)))
            with mock.patch("onionops.transport.run_cmd") as m_run:
                with self.assertRaises(ValueError):
                    tr.ssh("-oProxyCommand=id", "ping")
                m_run.assert_not_called()

        # 2. Compromised balancer returning malicious key in gen-health-auth is refused before SSH
        valid_inst = "a" * 56 + ".onion"
        valid_health = "b" * 56 + ".onion"
        valid_auth = "descriptor:x25519:" + "A" * 52

        class EvilBalTransport:
            mode_name = "prod"
            def active_balancer(self): return "balancer"
            def fronts(self): return ("front1",)
            def read_admin_file(self, rel): return None
            def ssh(self, target, cmd, **kwargs):
                if target.startswith("-"):
                    raise AssertionError(f"SSH option injection reached transport: {target!r}")
                if cmd == "get-instance-hostname":
                    return (valid_inst + "\n").encode()
                if cmd == "get-health-hostname":
                    return (valid_health + "\n").encode()
                if cmd == "ping":
                    return b""
                if cmd == "gen-health-auth":
                    return json.dumps({"-oProxyCommand=touch /tmp/pwn": valid_auth, "front1": valid_auth}).encode()
                raise AssertionError(f"unexpected ssh: {target} {cmd}")

        with self.assertRaises(RuntimeError) as ctx:
            register_fronts(EvilBalTransport())
        self.assertIn("REFUSED", str(ctx.exception))

    def test_c8_m1_m2_master_resolution_and_publish_version_and_staging(self) -> None:
        import importlib.util
        import io
        import tarfile as tfmod
        from onionops.fleet import current_max_bundle_version, publish_site, resolve_master_address

        if str(POC_DIR / "lib") not in sys.path:
            sys.path.insert(0, str(POC_DIR / "lib"))
        ospec = importlib.util.spec_from_file_location("front_ops_c9", POC_DIR / "front" / "ops_helper.py")
        assert ospec is not None and ospec.loader is not None
        omod = importlib.util.module_from_spec(ospec)
        ospec.loader.exec_module(omod)

        hspec = importlib.util.spec_from_file_location("front_health_c9", POC_DIR / "front" / "health.py")
        assert hspec is not None and hspec.loader is not None
        hmod = importlib.util.module_from_spec(hspec)
        hspec.loader.exec_module(hmod)

        real_master = "m" * 56 + ".onion"
        admin_files: dict[str, bytes] = {}

        def _make_inner_bundle_tar(version: int, manifest_bytes: bytes) -> bytes:
            buf = io.BytesIO()
            with tfmod.open(fileobj=buf, mode="w:") as tf:
                ti = tfmod.TarInfo(name="MANIFEST.json")
                ti.size = len(manifest_bytes)
                tf.addfile(ti, io.BytesIO(manifest_bytes))
            return buf.getvalue()

        with tempfile.TemporaryDirectory(prefix="test-c9-m1-") as tmp_str:
            tmp = Path(tmp_str)

            class FakeTransport:
                mode_name = "prod"
                slot_seconds = 86400
                def __init__(self, front_versions: dict[str, int], *, reject_front: str | None = None, stage_real: bool = True):
                    self.front_versions = front_versions
                    self.reject_front = reject_front
                    self.stage_real = stage_real
                    self.site_dirs: dict[str, Path] = {}
                    for fname in front_versions:
                        sd = tmp / f"site_{fname}_{id(self)}"
                        (sd / "staged").mkdir(parents=True, exist_ok=True)
                        (sd / "releases").mkdir(parents=True, exist_ok=True)
                        (sd / "rejected").mkdir(parents=True, exist_ok=True)
                        self.site_dirs[fname] = sd
                def fronts(self): return tuple(self.front_versions.keys())
                def read_admin_file(self, rel): return admin_files.get(rel)
                def write_admin_file(self, rel, data): admin_files[rel] = data
                def vault_status(self): return {"master": real_master, "backup": "b" * 56 + ".onion"}
                def build_site_tar(self, sde): return (0, b"public-tar", b"")
                def sign_bundle_tar(self, public_tar, version, sde):
                    man = json.dumps({"version": version, "files": {"index.html": "abc"}}).encode("utf-8")
                    inner_tar = _make_inner_bundle_tar(version, man)
                    buf = io.BytesIO()
                    with tfmod.open(fileobj=buf, mode="w:") as tf:
                        for name, data in ((f"bundle-{version}.tar", inner_tar), (f"bundle-{version}.tar.sig", b"sig")):
                            ti = tfmod.TarInfo(name=name)
                            ti.size = len(data)
                            tf.addfile(ti, io.BytesIO(data))
                    return buf.getvalue()
                def sftp_batch(self, target, user, files, batch, **kwargs):
                    sd = self.site_dirs[target]
                    for fn, raw in files.items():
                        if fn.endswith(".tar"):
                            v = int(fn[len("bundle-"):-len(".tar")])
                            if self.reject_front == target:
                                (sd / "rejected" / f"bundle-{v}.tar.reason").write_text("already staged\n", encoding="utf-8")
                            elif self.stage_real:
                                # Exact process_inbox layout: releases/<N>/MANIFEST.json + staged/<N>.json file!
                                with tfmod.open(fileobj=io.BytesIO(raw), mode="r:") as btf:
                                    man_data = btf.extractfile("MANIFEST.json").read()
                                rdir = sd / "releases" / str(v)
                                rdir.mkdir(parents=True, exist_ok=True)
                                (rdir / "MANIFEST.json").write_bytes(man_data)
                                (sd / "staged" / f"{v}.json").write_text(json.dumps({"version": v, "staged_at": 1000.0}), encoding="utf-8")
                def ssh(self, target, cmd, **kwargs):
                    if cmd == "get-master-address":
                        raise AssertionError("resolve_master_address must NEVER query fronts!")
                    if cmd == "status":
                        v = self.front_versions[target]
                        st = {"reachable": True, "health": {"bundle_version": v}}
                        st.update(omod._read_staging_status(self.site_dirs[target]))
                        return json.dumps(st).encode()
                    raise AssertionError(f"unexpected ssh: {target} {cmd}")

            # C8-M1 / C9-L5: resolve_master_address ignores fronts, pins valid inventory, and refuses to clobber corrupt inventory
            admin_files["inventory.json"] = b"{corrupt"
            ft = FakeTransport({"front1": 2, "front2": 2, "front3": 9999, "front4": 9999})
            self.assertEqual(resolve_master_address(ft), real_master)
            self.assertEqual(admin_files["inventory.json"], b"{corrupt")
            admin_files.pop("inventory.json")
            self.assertEqual(resolve_master_address(ft), real_master)
            self.assertEqual(json.loads(admin_files["inventory.json"])["master_address"], real_master)

            # C8-M2 / C9-I3: lower median resists even 2 of 4 compromised fronts inflating version
            self.assertEqual(current_max_bundle_version(ft), 2)

            # C9-M1: publish verifies EXACT MANIFEST.json sha256 via real ops_helper._read_staging_status
            res1 = publish_site(ft, stage_timeout_s=5.0)
            self.assertEqual(res1["version"], 3)
            self.assertEqual(admin_files["state/last_published_version"].decode().strip(), "3")
            # Health onion /status MUST NOT expose staging info (privacy vs seized balancer)
            h_payload = hmod.build_status_payload(
                selfcheck_path=tmp / "none.json",
                hostname_path=tmp / "none_hn",
                site_dir=ft.site_dirs["front1"],
            )
            self.assertNotIn("staged_versions", h_payload)
            self.assertNotIn("staged_bundles", h_payload)

            # Second publish in the SAME slot auto-increments to 4
            res2 = publish_site(ft, stage_timeout_s=5.0)
            self.assertEqual(res2["version"], 4)

            # Fail-fast on rejection (e.g. front2 writes rejected/bundle-5.tar.reason) AND version 5 is reserved!
            ft_rej = FakeTransport({"front1": 2, "front2": 2}, reject_front="front2")
            with self.assertRaises(RuntimeError) as rctx:
                publish_site(ft_rej, version=5, stage_timeout_s=5.0)
            self.assertIn("rejected=", str(rctx.exception))
            self.assertIn("already staged", str(rctx.exception))
            self.assertEqual(admin_files["state/last_published_version"].decode().strip(), "5")

    def test_c8_m3_m4_l2_l3_l5_l6_hardening(self) -> None:
        import os
        from unittest import mock
        from onionops.cli import _safe_term
        from onionops.fleet import enroll_machine, register_fronts
        from onionops.reconcile import _parse_node
        from onionops.transport import ProdConfig, ProdTransport

        # C8-M4 / C9-L3: NON-VACUOUS check that EVERY generated blog-vault & blog-sign RPC handler sets PYTHONPATH
        with tempfile.TemporaryDirectory(prefix="test-c8-q-") as tmp_str:
            out = Path(tmp_str)
            generate_qubes_kit(out)
            checked = 0
            for qdir in (out / "blog-vault", out / "blog-sign"):
                for script in sorted(qdir.glob("onionblog.*")):
                    txt = script.read_text(encoding="utf-8")
                    self.assertIn("PYTHONPATH", txt, f"{script.name} missing PYTHONPATH")
                    self.assertIn("/opt/pocblog", txt, f"{script.name} missing /opt/pocblog")
                    checked += 1
            self.assertGreaterEqual(checked, 10)
            watch_unit = (out / "blog-admin" / "onionblog-watch.service").read_text(encoding="utf-8")
            self.assertIn("RestartPreventExitStatus=3", watch_unit)

            # C9-M2: ProdTransport.admin_python imports pocblog even when PYTHONPATH is unset!
            tr = ProdTransport(ProdConfig(mode="qubes", admin_home=out))
            clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                res_out = tr.admin_python("import pocblog.safefs, pocblog.obconfig; print('POCBLOG_OK')")
            self.assertEqual(res_out.decode("utf-8").strip(), "POCBLOG_OK")

        # C8-M3: sign.py and vault.py quantize GPG signatures with --faked-system-time & day-only statements
        sign_src = (POC_DIR / "operator" / "sign" / "sign.py").read_text(encoding="utf-8")
        vault_src = (POC_DIR / "operator" / "vault" / "vault.py").read_text(encoding="utf-8")
        self.assertIn("--faked-system-time", sign_src)
        self.assertIn("--faked-system-time", vault_src)
        self.assertIn("%Y-%m-%dT00:00:00Z", vault_src)

        # C8-L2 / C9-L4: ANSI escapes, C0/C1 controls (U+009B CSI), and bidi overrides (U+202E) stripped
        self.assertEqual(_safe_term("\x1b[31mFAKE\x1b[0m\u009b31m\u202e\r\nOK\x07"), "FAKE31mOK")

        # C9-L9: reconcile._parse_node enforces strict _SAFE_NAME_RE
        for bad_name in ("1x", "front_1", "-evil"):
            with self.assertRaises(ValueError):
                _parse_node({"name": bad_name, "admin_onion": "a" * 56 + ".onion", "ssh_host_key": "ssh-ed25519 AAAA"}, role="balancer")

        # C8-L3: enroll_machine refuses when neither out_dir nor bootstrap_ssh is provided
        with self.assertRaises(ValueError):
            enroll_machine(
                None,  # type: ignore[arg-type]
                name="front1",
                role="front",
                enrollment={"admin_onion": "a" * 56 + ".onion", "health_onion": "b" * 56 + ".onion", "ssh_host_key": "ssh-ed25519 AAAA"},
                out_dir=None,
                bootstrap_ssh=None,
            )

        # C8-L5: conflicting duplicate health_onion skips offending fronts and registers honest ones
        dup_h = "h" * 56 + ".onion"
        honest_h = "g" * 56 + ".onion"
        valid_auth = "descriptor:x25519:" + "A" * 52

        class DupHealthTransport:
            mode_name = "prod"
            def active_balancer(self): return "balancer"
            def fronts(self): return ("front1", "front2", "front3")
            def read_admin_file(self, rel): return None
            def reload_balancer_ob(self, b): return "RUNNING"
            def ssh(self, target, cmd, **kwargs):
                if cmd == "get-instance-hostname":
                    return ({"front1": "a", "front2": "b", "front3": "c"}[target] * 56 + ".onion\n").encode()
                if cmd == "get-health-hostname":
                    return ((honest_h if target == "front3" else dup_h) + "\n").encode()
                if cmd in {"ping", "set-health-auth"}:
                    return b""
                if cmd == "gen-health-auth":
                    req = json.loads(kwargs["input"].decode())
                    assert list(req.keys()) == ["front3"], f"expected only honest front3, got {req}"
                    return json.dumps({"front3": valid_auth}).encode()
                if cmd == "update-fronts":
                    return b'{"active":["front3"]}'
                raise AssertionError(f"unexpected ssh: {target} {cmd}")

        reg = register_fronts(DupHealthTransport())
        self.assertEqual(reg["conflicting_health_onions"], ["front1", "front2"])
        self.assertEqual(list(reg["instances"].keys()), ["front3"])

        # C8-L6 & C8-I2/I3: guard --max-filesize 65536 and install.sh upfront captcha + non-empty ADMIN_ONION
        guard_src = (POC_DIR / "balancer" / "guard.py").read_text(encoding="utf-8")
        self.assertIn("--max-filesize", guard_src)
        self.assertIn("65536", guard_src)
        with tempfile.TemporaryDirectory(prefix="test-c8-kit-") as tmp_str:
            info = build_bootstrap_bundle("front", Path(tmp_str))
            ext = Path(tmp_str) / "ext"
            ext.mkdir()
            with tarfile.open(info["tarball"], "r:gz") as tf:
                tf.extractall(ext, filter="data")
            install_sh = (next(ext.iterdir()) / "install.sh").read_text(encoding="utf-8")
            self.assertIn('[[ -z "$ADMIN_ONION"', install_sh)
            self.assertIn('endgame-captcha binary required', install_sh)

    def test_c10_m1_l1_l2_l3_burned_balancer_blocks_reprovision_and_stale_apply(self) -> None:
        from onionops.fleet import (
            burn_node,
            enroll_machine,
            publish_site,
            reboot_balancer,
            renew_statement,
        )
        from onionops.reconcile import FleetSpec, NodeSpec, PolicySpec, apply_fleet

        old_onion = "a" * 56 + ".onion"
        new_onion = "b" * 56 + ".onion"
        f1_onion = "c" * 56 + ".onion"
        f1_health = "d" * 56 + ".onion"
        old_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldBurnedHostKey"
        new_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewFreshHostKey"
        f1_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFrontOneHostKey"
        old_master = "e" * 56 + ".onion"
        new_master = "f" * 56 + ".onion"
        new_backup = "g" * 56 + ".onion"

        admin_files: dict[str, bytes] = {
            "inventory.json": json.dumps({
                "active_balancer": "balancer-b",
                "balancer-b": {"admin_onion": new_onion},
                "front1": {"admin_onion": f1_onion, "health_onion": f1_health},
            }).encode("utf-8"),
            "ssh/known_hosts": f"{new_onion} {new_hk}\n{f1_onion} {f1_hk}\n".encode("utf-8"),
        }
        pushed_keys: list[tuple[str, bytes]] = []
        pruned_nodes: list[str] = []

        class PostMoveTransport:
            mode_name = "prod"
            service_manager = "systemd"
            slot_seconds = 86400
            def active_balancer(self): return "balancer-b"
            def fronts(self): return ("front1",)
            def read_admin_file(self, rel): return admin_files.get(rel)
            def write_admin_file(self, rel, data, mode=0o600): admin_files[rel] = data
            def delete_admin_file(self, rel): admin_files.pop(rel, None)
            def reboot_machine(self, target): pass
            def reload_balancer_ob(self, target): return "active"
            def vault_export_key(self, which): return b"NEW-LIVE-MASTER-KEY"
            def vault_status(self):
                return {"master": new_master, "backup": new_backup, "compromised": [old_master]}
            def vault_sign_statement(self, cur, bak, sup):
                self.last_stmt_args = (cur, bak, sup)
                return b"SIGNED-STMT"
            def write_build_file(self, rel, data):
                self.last_build_write = (rel, data)
            def admin_python(self, script, *args, input=None, **kwargs):
                if input:
                    req = json.loads(input.decode())
                    if "name" in req:
                        pruned_nodes.append(req["name"])
                return b"{}"
            def ssh(self, target, cmd, input=None, **kwargs):
                if cmd == "push-master-key":
                    pushed_keys.append((target, input or b""))
                    return b"ok"
                if cmd in {"ping", "ensure-config"}:
                    return b"ok"
                if cmd == "get-boot-id":
                    return b"new-boot-id-1234"
                if cmd == "status":
                    return json.dumps({"reachable": True, "fronts": [], "dropped": []}).encode()
                raise AssertionError(f"unexpected ssh: {target} {cmd}")

        tr = PostMoveTransport()
        # Burn old seized balancer (just as move-address finalization does)
        burn_node(tr, "balancer", admin_onion=old_onion, ssh_host_key=old_hk)

        # C10-M1 Repro 1: `reboot-balancer --target balancer` MUST fail closed before exporting/pushing key
        with self.assertRaises(PermissionError):
            reboot_balancer(tr, target="balancer")
        self.assertEqual(pushed_keys, [])

        # C10-M1 Repro 2: stale fleet.json targeting burned `balancer` MUST fail closed before pruning `balancer-b`
        stale_spec = FleetSpec(
            schema_version=1,
            mode="prod",
            balancer=NodeSpec(name="balancer", role="balancer", admin_onion=old_onion, ssh_host_key=old_hk),
            fronts=[NodeSpec(name="front1", role="front", admin_onion=f1_onion, ssh_host_key=f1_hk, health_onion=f1_health)],
            policy=PolicySpec(),
        )
        with tempfile.TemporaryDirectory(prefix="test-c10-stale-") as td:
            with self.assertRaises(PermissionError):
                apply_fleet(tr, stale_spec, out_dir=Path(td))
            self.assertEqual(pruned_nodes, [])

            # Even a NON-burned new balancer name in fleet.json cannot switch/prune active_balancer without explicit flag
            other_spec = FleetSpec(
                schema_version=1,
                mode="prod",
                balancer=NodeSpec(name="balancer-c", role="balancer", admin_onion="z" * 56 + ".onion", ssh_host_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherKey"),
                fronts=[NodeSpec(name="front1", role="front", admin_onion=f1_onion, ssh_host_key=f1_hk, health_onion=f1_health)],
                policy=PolicySpec(),
            )
            with self.assertRaises(PermissionError):
                apply_fleet(tr, other_spec, out_dir=Path(td))
            self.assertEqual(pruned_nodes, [])

            # C10-M1 Repro 3: re-enrolling a burned admin_onion or ssh_host_key under a new alias is refused
            with self.assertRaises(PermissionError):
                enroll_machine(
                    tr,
                    name="balancer-x",
                    role="balancer",
                    enrollment={"admin_onion": old_onion, "ssh_host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDiff"},
                    out_dir=Path(td),
                )
            with self.assertRaises(PermissionError):
                enroll_machine(
                    tr,
                    name="balancer-y",
                    role="balancer",
                    enrollment={"admin_onion": "y" * 56 + ".onion", "ssh_host_key": old_hk},
                    out_dir=Path(td),
                )

        # C10-L2: planned reboot on active `balancer-b` succeeds and refreshes persisted boot_id baseline
        res_rb = reboot_balancer(tr, target="balancer-b")
        self.assertTrue(res_rb["window_cleared"])
        self.assertEqual(admin_files["state/balancer_boot_id_balancer-b"].decode().strip(), "new-boot-id-1234")

        # C10-L1: vault.py cmd_status emits "compromised" AND renew_statement forwards supersedes == old_master
        vault_src = (POC_DIR / "operator" / "vault" / "vault.py").read_text(encoding="utf-8")
        self.assertIn('"compromised": compromised', vault_src)
        ren = renew_statement(tr, publish=False)
        self.assertEqual(ren["supersedes"], old_master)
        self.assertEqual(tr.last_stmt_args, (new_master, new_backup, old_master))

        # C10-L3: publish_site prefers matching staged hash over stale rejection AND never regresses last_published_version
        import io
        import tarfile as tfmod
        admin_files["state/last_published_version"] = b"10\n"
        man_bytes = json.dumps({"version": 7, "files": {"index.html": "abc"}}).encode("utf-8")
        man_sha = hashlib.sha256(man_bytes).hexdigest()

        class RetryPublishTransport(PostMoveTransport):
            def build_site_tar(self, sde): return (0, b"pub", b"")
            def sign_bundle_tar(self, public_tar, version, sde):
                inner = io.BytesIO()
                with tfmod.open(fileobj=inner, mode="w:") as btf:
                    ti = tfmod.TarInfo(name="MANIFEST.json")
                    ti.size = len(man_bytes)
                    btf.addfile(ti, io.BytesIO(man_bytes))
                outer = io.BytesIO()
                with tfmod.open(fileobj=outer, mode="w:") as otf:
                    for nm, dt in ((f"bundle-{version}.tar", inner.getvalue()), (f"bundle-{version}.tar.sig", b"sig")):
                        ti = tfmod.TarInfo(name=nm)
                        ti.size = len(dt)
                        otf.addfile(ti, io.BytesIO(dt))
                return outer.getvalue()
            def sftp_batch(self, target, user, files, batch, **kwargs): pass
            def ssh(self, target, cmd, **kwargs):
                if cmd == "status":
                    return json.dumps({
                        "reachable": True,
                        "health": {"bundle_version": 6},
                        "staged_bundles": {"7": man_sha},
                        "rejected_bundles": {"7": "duplicate retry already staged"},
                    }).encode()
                raise AssertionError(cmd)

        rpub = publish_site(RetryPublishTransport(), version=7, stage_timeout_s=5.0)
        self.assertEqual(rpub["version"], 7)
        self.assertEqual(admin_files["state/last_published_version"].decode().strip(), "10")

    def test_c11_m1_l1_l2_l3_move_address_end_to_end_and_guards(self) -> None:
        import io
        import tarfile as tfmod
        from unittest import mock

        from onionops.cli import _cmd_move_address, build_parser
        from onionops.fleet import (
            assert_balancer_not_latched,
            burn_node,
            enroll_machine,
            load_burned_nodes,
            reboot_balancer,
            register_fronts,
            rekey_fronts_staggered,
        )

        # CLI parser requires --target on move-address (C11-M1)
        parser = build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["move-address", "--confirmed"])

        bal_b_onion = "b" * 56 + ".onion"
        bal_c_onion = "c" * 56 + ".onion"
        bal_alias_onion = "e" * 56 + ".onion"
        f1_onion = "f" * 56 + ".onion"
        f2_onion = "g" * 56 + ".onion"
        f3_onion = "h" * 56 + ".onion"
        f1_h = "i" * 56 + ".onion"
        f2_h = "j" * 56 + ".onion"
        f3_h = "k" * 56 + ".onion"
        old_master = "m" * 56 + ".onion"
        new_master = "n" * 56 + ".onion"
        new_backup = "p" * 56 + ".onion"
        bal_b_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBalBKey"
        bal_c_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBalCKey"
        bal_burned_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBurnedAliasKey"
        valid_auth = "descriptor:x25519:" + "A" * 52

        inv_init = {
            "active_balancer": "balancer-b",
            "master_address": old_master,
            "balancer-b": {"admin_onion": bal_b_onion, "role": "balancer"},
            "balancer-c": {"admin_onion": bal_c_onion, "role": "balancer"},
            "balancer-alias": {"admin_onion": bal_alias_onion, "role": "balancer"},
            "front1": {"admin_onion": f1_onion, "health_onion": f1_h, "role": "front"},
            "front2": {"admin_onion": f2_onion, "health_onion": f2_h, "role": "front"},
            "front3": {"admin_onion": f3_onion, "health_onion": f3_h, "role": "front"},
        }
        kh_init = (
            f"{bal_b_onion} {bal_b_hk}\n"
            f"{bal_c_onion} {bal_c_hk}\n"
            f"{bal_alias_onion} {bal_burned_hk}\n"
        )
        admin_files: dict[str, bytes] = {
            "inventory.json": (json.dumps(inv_init) + "\n").encode("utf-8"),
            "ssh/known_hosts": kh_init.encode("utf-8"),
            "state/balancer_status": b"compromised\n",
        }
        front_masters = {"front1": old_master, "front2": old_master, "front3": old_master}
        front_insts = {
            "front1": "q" * 56 + ".onion",
            "front2": "r" * 56 + ".onion",
            "front3": "s" * 56 + ".onion",
        }
        front_healths = {"front1": f1_h, "front2": f2_h, "front3": f3_h}
        dead_fronts: set[str] = {"front2"}
        reboots: list[str] = []
        exported_keys: list[str] = []
        pushed_keys: list[tuple[str, bytes]] = []
        gen_auth_targets: list[str] = []
        promoted = [False]
        man_bytes = b'{"version": 2}'
        man_sha = hashlib.sha256(man_bytes).hexdigest()

        class MoveSimTransport:
            mode_name = "prod"
            slot_seconds = 300
            service_manager = "systemd"
            cfg = type("Cfg", (), {"admin_home": Path("/tmp")})()

            def active_balancer(self):
                inv = json.loads(admin_files["inventory.json"].decode("utf-8"))
                return str(inv.get("active_balancer", "balancer-b"))

            def fronts(self):
                return ("front1", "front2", "front3")

            def read_admin_file(self, rel):
                return admin_files.get(rel)

            def write_admin_file(self, rel, data, mode=0o644):
                admin_files[rel] = data

            def delete_admin_file(self, rel):
                admin_files.pop(rel, None)

            def write_build_file(self, rel, data):
                admin_files[f"build/{rel}"] = data

            def vault_status(self):
                if promoted[0]:
                    return {"master": new_master, "backup": new_backup, "compromised": [old_master]}
                return {"master": old_master, "backup": new_master, "compromised": []}

            def vault_export_key(self, which):
                exported_keys.append(which)
                return f"KEY-{which}".encode()

            def vault_promote_backup(self):
                promoted[0] = True
                return {"new_master": new_master, "new_backup": new_backup}

            def vault_sign_statement(self, m, b, s):
                return f"SIGNED {m} {b} {s}\n".encode()

            def build_site_tar(self, sde):
                return (0, b"PUBLIC_TAR", b"")

            def sign_bundle_tar(self, public_tar, version, sde):
                inner = io.BytesIO()
                with tfmod.open(fileobj=inner, mode="w:") as itf:
                    ti = tfmod.TarInfo(name="MANIFEST.json")
                    ti.size = len(man_bytes)
                    itf.addfile(ti, io.BytesIO(man_bytes))
                outer = io.BytesIO()
                with tfmod.open(fileobj=outer, mode="w:") as otf:
                    for nm, dt in ((f"bundle-{version}.tar", inner.getvalue()), (f"bundle-{version}.tar.sig", b"sig")):
                        ti = tfmod.TarInfo(name=nm)
                        ti.size = len(dt)
                        otf.addfile(ti, io.BytesIO(dt))
                return outer.getvalue()

            def sftp_batch(self, target, user, files, batch, **kwargs):
                if target in dead_fronts:
                    raise RuntimeError(f"{target} unreachable")

            def reboot_machine(self, target):
                reboots.append(target)
                # Simulate fresh instance onion on front reboot
                if target in front_insts:
                    cur = front_insts[target]
                    nxt = ("t" if cur[0] != "t" else "u") * 56 + ".onion"
                    front_insts[target] = nxt

            def reload_balancer_ob(self, target):
                return "RUNNING"

            def reload_admin_tor(self):
                pass

            def admin_python(self, script, input=None, timeout=60):
                return json.dumps({
                    "admin_pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdm",
                    "inbox_pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIInb",
                    "operator_auth": valid_auth,
                }).encode()

            def sign_export_content_pub(self, armored=False):
                return b"GPG"

            def ssh(self, target, cmd, **kwargs):
                if target in dead_fronts:
                    raise subprocess.CalledProcessError(255, ["ssh", target, cmd])
                if cmd == "push-master-key":
                    pushed_keys.append((target, kwargs.get("input", b"")))
                    return b""
                if cmd == "set-master-address":
                    front_masters[target] = kwargs["input"].decode().strip().lower()
                    return b""
                if cmd == "get-master-address":
                    return (front_masters[target] + "\n").encode()
                if cmd == "get-instance-hostname":
                    return (front_insts[target] + "\n").encode()
                if cmd == "get-health-hostname":
                    return (front_healths[target] + "\n").encode()
                if cmd in {"ping", "set-health-auth", "ensure-config"}:
                    return b""
                if cmd == "get-boot-id":
                    return b"boot-id-bal-c\n"
                if cmd == "gen-health-auth":
                    gen_auth_targets.append(target)
                    req = json.loads(kwargs["input"].decode())
                    return json.dumps({k: valid_auth for k in req}).encode()
                if cmd == "update-fronts":
                    return b'{"active":["front1","front3"]}'
                if cmd == "status":
                    if target.startswith("balancer"):
                        return json.dumps({"fronts": []}).encode()
                    return json.dumps({
                        "reachable": True,
                        "health": {"bundle_version": 1},
                        "staged_bundles": {"2": man_sha},
                        "rejected_bundles": {},
                    }).encode()
                raise AssertionError(f"unexpected ssh: {target} {cmd}")

        tr = MoveSimTransport()

        # C11-I1: empty or non-object burned_nodes.json fails closed
        admin_files["state/burned_nodes.json"] = b""
        with self.assertRaises(RuntimeError):
            load_burned_nodes(tr)
        admin_files["state/burned_nodes.json"] = b"[1, 2]\n"
        with self.assertRaises(RuntimeError):
            load_burned_nodes(tr)
        admin_files.pop("state/burned_nodes.json")

        # C11-M1: refused move-address --target <active_balancer> MUST NOT open the latch!
        with mock.patch("onionops.cli._make_transport", return_value=tr):
            rc_same = _cmd_move_address(parser.parse_args(["move-address", "--confirmed", "--target", "balancer-b"]))
        self.assertEqual(rc_same, 2)
        self.assertNotIn("state/move_target", admin_files)
        self.assertEqual(exported_keys, [])
        with self.assertRaises(PermissionError):
            rekey_fronts_staggered(tr)
        with self.assertRaises(PermissionError):
            reboot_balancer(tr, target="balancer-b")

        # C11-M1 defense-in-depth: even if move_target were manually set == active_balancer, latch still refuses
        admin_files["state/move_target"] = b"balancer-b\n"
        with self.assertRaises(PermissionError):
            assert_balancer_not_latched(tr, "balancer-b")
        admin_files.pop("state/move_target")

        # C11-L2: move-address and reboot-balancer refuse targeting a front BEFORE latching or exporting keys
        with mock.patch("onionops.cli._make_transport", return_value=tr):
            with self.assertRaises(PermissionError):
                _cmd_move_address(parser.parse_args(["move-address", "--confirmed", "--target", "front1"]))
        with self.assertRaises(PermissionError):
            reboot_balancer(tr, target="front1")
        self.assertEqual(exported_keys, [])
        self.assertNotIn("state/move_target", admin_files)

        # C11-I2: move-address refuses a target alias sharing a burned SSH host key BEFORE latching
        burn_node(tr, "balancer-ancient", admin_onion="z" * 56 + ".onion", ssh_host_key=bal_burned_hk)
        with mock.patch("onionops.cli._make_transport", return_value=tr):
            with self.assertRaises(PermissionError):
                _cmd_move_address(parser.parse_args(["move-address", "--confirmed", "--target", "balancer-alias"]))
        self.assertNotIn("state/move_target", admin_files)

        # C11-L1: full end-to-end _cmd_move_address succeeds with front2 dead (majority 2/3 alive)!
        def _fast_wait(pred, timeout_s=60.0, interval_s=4.0):
            for _ in range(3):
                if pred():
                    return True
            return False

        with (
            mock.patch("onionops.cli._make_transport", return_value=tr),
            mock.patch("onionops.cli.prune_node_from_admin"),
            mock.patch("onionops.fleet.wait_until", side_effect=_fast_wait),
            mock.patch("onionops.fleet.time.sleep"),
        ):
            rc_ok = _cmd_move_address(parser.parse_args(["move-address", "--confirmed", "--target", "balancer-c"]))
        self.assertEqual(rc_ok, 0)
        inv_after = json.loads(admin_files["inventory.json"].decode("utf-8"))
        self.assertEqual(inv_after["active_balancer"], "balancer-c")
        self.assertEqual(inv_after["master_address"], new_master)
        self.assertNotIn("balancer-b", inv_after)
        self.assertEqual(admin_files["state/balancer_status"].decode().strip(), "ok")
        self.assertNotIn("state/move_target", admin_files)
        self.assertNotIn("state/move_state.json", admin_files)
        burned_names = {r["name"] for r in load_burned_nodes(tr)}
        self.assertIn("balancer-b", burned_names)
        self.assertEqual(pushed_keys, [("balancer-c", b"KEY-backup")])

        # C11-L1 recovery: when front2 returns online with stale old_master, register_fronts heals & reboots it!
        dead_fronts.clear()
        reboots.clear()
        reg_heal = register_fronts(tr)
        self.assertEqual(reg_heal["master_synced_fronts"], ["front2"])
        self.assertEqual(front_masters["front2"], new_master)
        self.assertIn("front2", reboots)

        # C11-L3: enroll_machine with allow_no_balancer_auth=True NEVER contacts balancer even while latched;
        # allow_no_balancer_auth=False refuses while latched!
        admin_files["state/balancer_status"] = b"compromised\n"
        gen_auth_targets.clear()
        with tempfile.TemporaryDirectory(prefix="test-c11-l3-") as td:
            enroll_machine(
                tr,
                name="front4",
                role="front",
                enrollment={
                    "admin_onion": "v" * 56 + ".onion",
                    "health_onion": "w" * 56 + ".onion",
                    "ssh_host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF4",
                },
                out_dir=Path(td),
                allow_no_balancer_auth=True,
            )
            self.assertEqual(gen_auth_targets, [])
            with self.assertRaises(PermissionError):
                enroll_machine(
                    tr,
                    name="front4",
                    role="front",
                    enrollment={
                        "admin_onion": "v" * 56 + ".onion",
                        "health_onion": "w" * 56 + ".onion",
                        "ssh_host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF4",
                    },
                    out_dir=Path(td),
                    allow_no_balancer_auth=False,
                )
            self.assertEqual(gen_auth_targets, [])

    def test_c12_m1_l1_l2_l3_apply_burn_aliasing_latch_and_resume(self) -> None:
        import io
        import tarfile as tfmod
        from unittest import mock

        from onionops.cli import _cmd_move_address, build_parser
        from onionops.fleet import (
            assert_balancer_not_latched,
            enroll_machine,
            latch_compromised,
            load_burned_nodes,
            reboot_balancer,
        )
        from onionops.reconcile import FleetSpec, NodeSpec, PolicySpec, apply_fleet

        parser = build_parser()
        old_b_onion = "a" * 56 + ".onion"
        new_b_onion = "b" * 56 + ".onion"
        f1_onion = "c" * 56 + ".onion"
        f2_onion = "d" * 56 + ".onion"
        f3_onion = "e" * 56 + ".onion"
        f1_h = "f" * 56 + ".onion"
        f2_h = "g" * 56 + ".onion"
        f3_h = "h" * 56 + ".onion"
        old_master = "m" * 56 + ".onion"
        new_master = "n" * 56 + ".onion"
        new_backup = "p" * 56 + ".onion"
        old_b_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldBalKey"
        new_b_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewBalKey"
        f1_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF1Key"
        f2_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF2Key"
        f3_hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF3Key"
        valid_auth = "descriptor:x25519:" + "A" * 52

        # C12-L1: FleetSpec rejects duplicate admin_onion, ssh_host_key, or health_onion
        raw_spec = json.loads((OPS_DIR / "fleet.example.json").read_text(encoding="utf-8"))
        dup_onion = json.loads(json.dumps(raw_spec))
        dup_onion["fronts"][0]["admin_onion"] = dup_onion["balancer"]["admin_onion"]
        with self.assertRaises(ValueError):
            FleetSpec.from_dict(dup_onion)
        dup_hk = json.loads(json.dumps(raw_spec))
        dup_hk["fronts"][0]["ssh_host_key"] = dup_hk["balancer"]["ssh_host_key"]
        with self.assertRaises(ValueError):
            FleetSpec.from_dict(dup_hk)
        dup_health = json.loads(json.dumps(raw_spec))
        dup_health["fronts"][1]["health_onion"] = dup_health["fronts"][0]["health_onion"]
        with self.assertRaises(ValueError):
            FleetSpec.from_dict(dup_health)

        admin_files: dict[str, bytes] = {
            "inventory.json": (
                json.dumps(
                    {
                        "active_balancer": "balancer",
                        "master_address": old_master,
                        "balancer": {"admin_onion": old_b_onion, "role": "balancer"},
                        "balancer-b": {"admin_onion": new_b_onion, "role": "balancer"},
                        "front1": {"admin_onion": f1_onion, "health_onion": f1_h, "role": "front"},
                        "front2": {"admin_onion": f2_onion, "health_onion": f2_h, "role": "front"},
                        "front3": {"admin_onion": f3_onion, "health_onion": f3_h, "role": "front"},
                    }
                )
                + "\n"
            ).encode("utf-8"),
            "ssh/known_hosts": (
                f"{old_b_onion} {old_b_hk}\n"
                f"{new_b_onion} {new_b_hk}\n"
                f"{f1_onion} {f1_hk}\n"
                f"{f2_onion} {f2_hk}\n"
                f"{f3_onion} {f3_hk}\n"
            ).encode("utf-8"),
        }
        admin_python_calls: list[str] = []
        promote_calls = [0]
        fail_publish_once = [True]
        dead_fronts: set[str] = set()
        front_insts = {
            "front1": "q" * 56 + ".onion",
            "front2": "r" * 56 + ".onion",
            "front3": "s" * 56 + ".onion",
        }
        front_masters = {"front1": old_master, "front2": old_master, "front3": old_master}
        man_bytes = b'{"version": 2}'
        man_sha = hashlib.sha256(man_bytes).hexdigest()

        class C12Transport:
            mode_name = "qubes"  # Real production mode name (C12-I1)
            slot_seconds = 300
            service_manager = "systemd"
            cfg = type("Cfg", (), {"admin_home": Path("/tmp")})()

            def active_balancer(self):
                return str(json.loads(admin_files["inventory.json"].decode()).get("active_balancer", "balancer"))

            def fronts(self):
                return ("front1", "front2", "front3")

            def read_admin_file(self, rel):
                return admin_files.get(rel)

            def write_admin_file(self, rel, data, mode=0o644):
                admin_files[rel] = data

            def delete_admin_file(self, rel):
                admin_files.pop(rel, None)

            def write_build_file(self, rel, data):
                admin_files[f"build/{rel}"] = data

            def reload_admin_tor(self):
                pass

            def reload_balancer_ob(self, target):
                return "RUNNING"

            def sign_export_content_pub(self, armored=False):
                return b"GPG"

            def admin_python(self, script, input=None, timeout=60):
                admin_python_calls.append(script[:20])
                return json.dumps({
                    "admin_pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdm",
                    "inbox_pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIInb",
                    "operator_auth": valid_auth,
                }).encode()

            def vault_status(self):
                if promote_calls[0] > 0:
                    return {"master": new_master, "backup": new_backup, "compromised": [old_master]}
                return {"master": old_master, "backup": new_master, "compromised": []}

            def vault_export_key(self, which):
                return f"KEY-{which}".encode()

            def vault_promote_backup(self):
                promote_calls[0] += 1
                return {"new_master": new_master, "new_backup": new_backup}

            def vault_sign_statement(self, m, b, s):
                return f"STMT {m} {b} {s}\n".encode()

            def build_site_tar(self, sde):
                return (0, b"PUB", b"")

            def sign_bundle_tar(self, pub, ver, sde):
                if fail_publish_once[0]:
                    fail_publish_once[0] = False
                    raise RuntimeError("simulated crash during publish")
                inner = io.BytesIO()
                with tfmod.open(fileobj=inner, mode="w:") as itf:
                    ti = tfmod.TarInfo(name="MANIFEST.json")
                    ti.size = len(man_bytes)
                    itf.addfile(ti, io.BytesIO(man_bytes))
                outer = io.BytesIO()
                with tfmod.open(fileobj=outer, mode="w:") as otf:
                    for nm, dt in ((f"bundle-{ver}.tar", inner.getvalue()), (f"bundle-{ver}.tar.sig", b"sig")):
                        ti = tfmod.TarInfo(name=nm)
                        ti.size = len(dt)
                        otf.addfile(ti, io.BytesIO(dt))
                return outer.getvalue()

            def sftp_batch(self, target, user, files, batch, **kwargs):
                if target in dead_fronts:
                    raise RuntimeError("dead")

            def reboot_machine(self, target):
                if target in front_insts:
                    cur = front_insts[target]
                    front_insts[target] = ("t" if cur[0] != "t" else "u") * 56 + ".onion"

            def ssh(self, target, cmd, **kwargs):
                if target in dead_fronts:
                    raise subprocess.CalledProcessError(255, ["ssh", target, cmd])
                if cmd == "set-master-address":
                    front_masters[target] = kwargs["input"].decode().strip().lower()
                    return b""
                if cmd == "get-master-address":
                    return (front_masters[target] + "\n").encode()
                if cmd == "get-instance-hostname":
                    return (front_insts[target] + "\n").encode()
                if cmd == "get-health-hostname":
                    return ({"front1": f1_h, "front2": f2_h, "front3": f3_h}[target] + "\n").encode()
                if cmd in {"ping", "set-health-auth", "push-master-key", "ensure-config"}:
                    return b""
                if cmd == "get-boot-id":
                    return b"boot-bal-b\n"
                if cmd == "gen-health-auth":
                    req = json.loads(kwargs["input"].decode())
                    return json.dumps({k: valid_auth for k in req}).encode()
                if cmd == "update-fronts":
                    return b'{"active":["front1","front2","front3"]}'
                if cmd == "status":
                    if target.startswith("balancer"):
                        return json.dumps({"fronts": []}).encode()
                    return json.dumps({
                        "reachable": True,
                        "health": {"bundle_version": 1},
                        "staged_bundles": {"2": man_sha},
                        "rejected_bundles": {},
                    }).encode()
                raise AssertionError(f"unexpected ssh: {target} {cmd}")

        tr = C12Transport()

        # C12-I1: reboot_balancer enforces require_enrolled on real mode_name="qubes"
        with self.assertRaises(PermissionError):
            reboot_balancer(tr, target="balancer-unenrolled")

        # C12-L1: enroll refuses aliasing another node's admin_onion or ssh_host_key BEFORE admin_python
        with tempfile.TemporaryDirectory(prefix="test-c12-") as td:
            with self.assertRaises(PermissionError):
                enroll_machine(
                    tr,
                    name="balancer-evil",
                    role="balancer",
                    enrollment={"admin_onion": old_b_onion, "ssh_host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDiff"},
                    out_dir=Path(td),
                )
            with self.assertRaises(PermissionError):
                enroll_machine(
                    tr,
                    name="balancer-evil2",
                    role="balancer",
                    enrollment={"admin_onion": "z" * 56 + ".onion", "ssh_host_key": old_b_hk},
                    out_dir=Path(td),
                )
            self.assertEqual(admin_python_calls, [])

            # C12-L3: manual latch halts balancer ops immediately without move_target
            latch_res = latch_compromised(tr)
            self.assertEqual(latch_res["balancer_status"], "compromised")
            with self.assertRaises(PermissionError):
                assert_balancer_not_latched(tr, "balancer")

            # C12-L2: front enroll while latched fails BEFORE calling admin_python (no state mutation!)
            with self.assertRaises(PermissionError):
                enroll_machine(
                    tr,
                    name="front4",
                    role="front",
                    enrollment={
                        "admin_onion": "x" * 56 + ".onion",
                        "health_onion": "y" * 56 + ".onion",
                        "ssh_host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF4",
                    },
                    out_dir=Path(td),
                )
            self.assertEqual(admin_python_calls, [])

            # C12-M1 #3: cannot re-enroll seized active balancer's name while latched
            with self.assertRaises(PermissionError):
                enroll_machine(
                    tr,
                    name="balancer",
                    role="balancer",
                    enrollment={"admin_onion": "v" * 56 + ".onion", "ssh_host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINew"},
                    out_dir=Path(td),
                )
            self.assertEqual(admin_python_calls, [])

            # C12-I2: move-address aborts BEFORE vault promote when < quorum fronts reachable (2/3 dead)
            dead_fronts.update({"front2", "front3"})
            with mock.patch("onionops.cli._make_transport", return_value=tr):
                with self.assertRaises(RuntimeError) as qctx:
                    _cmd_move_address(parser.parse_args(["move-address", "--confirmed", "--target", "balancer-b"]))
            self.assertIn("quorum", str(qctx.exception))
            self.assertEqual(promote_calls[0], 0)
            dead_fronts.clear()

            # C12-M1 #2 + C12-I6: interrupted move crashes at publish AFTER promote, `apply` is refused
            # even with --allow-balancer-switch & move_target=balancer-b, then resume finalizes with
            # single promote and burns old balancer from snapshotted identity!
            with mock.patch("onionops.cli._make_transport", return_value=tr):
                with self.assertRaises(RuntimeError):
                    _cmd_move_address(parser.parse_args(["move-address", "--confirmed", "--target", "balancer-b"]))
            self.assertEqual(promote_calls[0], 1)
            ms = json.loads(admin_files["state/move_state.json"].decode())
            self.assertEqual(ms["phase"], "promoted")
            self.assertEqual(ms["old_balancer_onion"], old_b_onion)
            self.assertEqual(ms["old_balancer_ssh_host_key"], old_b_hk)

            spec_b = FleetSpec(
                schema_version=1,
                mode="qubes",
                balancer=NodeSpec(name="balancer-b", role="balancer", admin_onion=new_b_onion, ssh_host_key=new_b_hk),
                fronts=(
                    NodeSpec(name="front1", role="front", admin_onion=f1_onion, ssh_host_key=f1_hk, health_onion=f1_h),
                    NodeSpec(name="front2", role="front", admin_onion=f2_onion, ssh_host_key=f2_hk, health_onion=f2_h),
                    NodeSpec(name="front3", role="front", admin_onion=f3_onion, ssh_host_key=f3_hk, health_onion=f3_h),
                ),
                policy=PolicySpec(),
            )
            with self.assertRaises(PermissionError):
                apply_fleet(tr, spec_b, out_dir=Path(td), allow_balancer_switch=True)

            # Resume move-address: must NOT double-promote, must burn snapshotted old balancer identity
            with mock.patch("onionops.cli._make_transport", return_value=tr), mock.patch("onionops.cli.prune_node_from_admin"):
                rc = _cmd_move_address(parser.parse_args(["move-address", "--confirmed", "--target", "balancer-b"]))
            self.assertEqual(rc, 0)
            self.assertEqual(promote_calls[0], 1)
            burned = load_burned_nodes(tr)
            self.assertEqual(len(burned), 1)
            self.assertEqual(burned[0]["name"], "balancer")
            self.assertEqual(burned[0]["admin_onion"], old_b_onion)
            self.assertEqual(burned[0]["ssh_host_key"], old_b_hk)

            # C12-M1 #1: explicit `apply --allow-balancer-switch` (unlatched planned swap) burns the old active balancer!
            spec_c = FleetSpec(
                schema_version=1,
                mode="qubes",
                balancer=NodeSpec(
                    name="balancer-c",
                    role="balancer",
                    admin_onion="w" * 56 + ".onion",
                    ssh_host_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBalCKey",
                ),
                fronts=(
                    NodeSpec(name="front1", role="front", admin_onion=f1_onion, ssh_host_key=f1_hk, health_onion=f1_h),
                    NodeSpec(name="front2", role="front", admin_onion=f2_onion, ssh_host_key=f2_hk, health_onion=f2_h),
                    NodeSpec(name="front3", role="front", admin_onion=f3_onion, ssh_host_key=f3_hk, health_onion=f3_h),
                ),
                policy=PolicySpec(),
            )
            with (
                mock.patch("onionops.reconcile._prune_node_from_admin"),
                mock.patch("onionops.reconcile.enroll_machine", return_value={"name": "balancer-c", "apply_script_path": str(Path(td) / "apply-public-balancer-c.sh")}),
            ):
                res_sw = apply_fleet(tr, spec_c, out_dir=Path(td), allow_balancer_switch=True)
            burned_sw = res_sw["actions"]["burned"]
            self.assertEqual(len(burned_sw), 1)
            self.assertEqual(burned_sw[0]["name"], "balancer-b")
            self.assertEqual(burned_sw[0]["admin_onion"], new_b_onion)
            self.assertEqual(burned_sw[0]["ssh_host_key"], new_b_hk)


class TestCloudInitAndFleetSpec(unittest.TestCase):
    def test_example_fleet_spec_validates_and_renders_policy(self) -> None:
        spec = FleetSpec.from_file(OPS_DIR / "fleet.example.json")
        self.assertEqual(spec.schema_version, 1)
        self.assertEqual(spec.balancer.name, "balancer")
        self.assertEqual(len(spec.fronts), 4)
        env_txt = spec.policy.render_front_env()
        self.assertIn("INTRO_DOS=1", env_txt)
        self.assertIn("SLOT_SECONDS=86400", env_txt)

    def test_fleet_spec_rejects_bad_onion_or_duplicate_names(self) -> None:
        raw = json.loads((OPS_DIR / "fleet.example.json").read_text(encoding="utf-8"))
        bad = json.loads(json.dumps(raw))
        bad["balancer"]["admin_onion"] = "not-an-onion"
        with self.assertRaises(ValueError):
            FleetSpec.from_dict(bad)

        dup = json.loads(json.dumps(raw))
        dup["fronts"][1]["name"] = "front1"
        with self.assertRaises(ValueError):
            FleetSpec.from_dict(dup)

    def test_cloud_init_embeds_verified_tarball_cleanly(self) -> None:
        import base64

        with tempfile.TemporaryDirectory(prefix="test-ci-") as tmp_str:
            out = Path(tmp_str)
            for role in ("front", "balancer"):
                info = generate_cloud_init(role, out, allow_bootstrap_ssh=(role == "front"))
                ci_path = Path(info["cloud_init_yaml"])
                text = ci_path.read_text(encoding="utf-8")
                self.assertTrue(text.startswith("#cloud-config\n"))
                self.assertIn(info["embedded_kit_sha256"], text)
                self.assertNotIn(".strip()", text)
                if role == "front":
                    self.assertIn("--allow-bootstrap-ssh", text)
                else:
                    self.assertNotIn("--allow-bootstrap-ssh", text)
                # Extract base64 content block and verify it matches embedded_kit_sha256
                lines = text.splitlines()
                start = lines.index("    content: |") + 1
                b64_lines = []
                for ln in lines[start:]:
                    if ln.startswith("      "):
                        b64_lines.append(ln.strip())
                    else:
                        break
                raw_tgz = base64.b64decode("".join(b64_lines))
                self.assertEqual(hashlib.sha256(raw_tgz).hexdigest(), info["embedded_kit_sha256"])


class TestCliParser(unittest.TestCase):
    def test_cli_subcommands_parse(self) -> None:
        parser = build_parser()
        for argv in (
            ["status"],
            ["--json", "status"],
            ["publish"],
            ["publish", "--version", "5"],
            ["new-post", "--title", "Test"],
            ["verify"],
            ["renew-statement"],
            ["upgrade", "--dry-run"],
            ["drill", "--month", "3"],
            ["reboot-balancer"],
            ["latch"],
            ["rekey-fronts"],
            ["move-address", "--confirmed", "--target", "balancer-b"],
            ["bootstrap-bundle", "--role", "both", "--out", "/tmp/x"],
            ["cloud-init", "--role", "both", "--out", "/tmp/ci"],
            ["export-spec", "--out", "/tmp/fleet.json"],
            ["diff", "--spec", "/tmp/fleet.json"],
            ["apply", "--spec", "/tmp/fleet.json", "--dry-run"],
            ["qubes-setup", "--out", "/tmp/q"],
            ["verify-endgame", "--archive", "/tmp/a.tar.gz"],
        ):
            ns = parser.parse_args(argv)
            self.assertIsNotNone(ns.cmd)


if __name__ == "__main__":
    unittest.main()
