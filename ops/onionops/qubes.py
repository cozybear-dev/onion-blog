"""Qubes OS + Whonix qrexec setup kit generator & Tails offline workstation helper.

Eliminates manual policy/RPC authoring across the 4 operator compartments from
docs/superpowers/plans/2026-12-02-onion-blog-production.md §1.1 & §1.2:
- `dom0`: `/etc/qubes/policy.d/30-onion-blog.policy` (ALL vault key exports & signing require `ask`!)
- `blog-vault`: `/etc/qubes-rpc/onionblog.Vault*`
- `blog-sign`: `/etc/qubes-rpc/onionblog.Sign*` (pulls tar directly from `blog-build` — M-4!)
- `blog-build`: `/etc/qubes-rpc/onionblog.Build*`
- `blog-admin`: `~/.onionblog/config.json` + systemd user units for `blogctl watch` & daily `rekey-fronts`
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def render_dom0_policy(
    *,
    admin_qube: str = "blog-admin",
    build_qube: str = "blog-build",
    sign_qube: str = "blog-sign",
    vault_qube: str = "blog-vault",
) -> str:
    return f"""# Qubes qrexec policy for Anonymous Onion Blog (Prod §1.1 / Audit N4 + M-4)
# Install to /etc/qubes/policy.d/30-onion-blog.policy in dom0.
#
# CRITICAL INVARIANTS:
# 1. Every secret export or signing call to {vault_qube} uses `ask`.
# 2. {sign_qube} pulls unsigned site tars DIRECTLY from {build_qube} (`onionblog.BuildFetchTar`);
#    {admin_qube} NEVER feeds unsigned content into {sign_qube}.
# 3. `onionblog.BuildWriteFile` is restricted to the exact argument `+address_txt_asc` (`ask`),
#    visible in the dom0 prompt; writing `static/keys/*` or arbitrary paths is denied.

# Air-gapped build -> sign direct pull (admin never touches unsigned tar — M-4)
onionblog.BuildFetchTar                *                {sign_qube}   {build_qube}  allow

# Content pipeline triggered by admin
onionblog.BuildSite                    *                {admin_qube}  {build_qube}  allow
onionblog.BuildWriteFile               +address_txt_asc {admin_qube}  {build_qube}  ask
onionblog.BuildWriteFile               *                @anyvm        @anyvm        deny
onionblog.SignBundle                   *                {admin_qube}  {sign_qube}   ask
onionblog.SignExportPubAsc             *                {admin_qube}  {sign_qube}   allow
onionblog.SignExportPubGpg             *                {admin_qube}  {sign_qube}   allow

# Vault operations: ALWAYS `ask` in dom0
onionblog.VaultStatus                  *                {admin_qube}  {vault_qube}  ask
onionblog.VaultExportIdentityAsc       *                {admin_qube}  {vault_qube}  ask
onionblog.VaultExportIdentityGpg       *                {admin_qube}  {vault_qube}  ask
onionblog.VaultExportMaster            *                {admin_qube}  {vault_qube}  ask
onionblog.VaultExportBackup            *                {admin_qube}  {vault_qube}  ask
onionblog.VaultPromoteBackup           *                {admin_qube}  {vault_qube}  ask
onionblog.VaultRotateBackup            *                {admin_qube}  {vault_qube}  ask
onionblog.VaultSignStatement           *                {admin_qube}  {vault_qube}  ask

# Default deny everything else
onionblog.*                            *                @anyvm        @anyvm        deny
"""


def _vault_rpc_scripts() -> dict[str, str]:
    return {
        "onionblog.VaultStatus": """#!/usr/bin/env bash
set -euo pipefail
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/vault.py status
""",
        "onionblog.VaultExportIdentityAsc": """#!/usr/bin/env bash
set -euo pipefail
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/vault.py export-identity-pub --armored
""",
        "onionblog.VaultExportIdentityGpg": """#!/usr/bin/env bash
set -euo pipefail
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/vault.py export-identity-pub
""",
        "onionblog.VaultExportMaster": """#!/usr/bin/env bash
set -euo pipefail
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/vault.py export master
""",
        "onionblog.VaultExportBackup": """#!/usr/bin/env bash
set -euo pipefail
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/vault.py export backup
""",
        "onionblog.VaultPromoteBackup": """#!/usr/bin/env bash
set -euo pipefail
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/vault.py promote-backup
""",
        "onionblog.VaultRotateBackup": """#!/usr/bin/env bash
set -euo pipefail
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/vault.py rotate-backup
""",
        "onionblog.VaultSignStatement": """#!/usr/bin/env bash
set -euo pipefail
# N4 / C8-M4: vault derives current/backup/supersedes strictly from its own key state (--derive)
# and never signs attacker-supplied addresses from blog-admin stdin.
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/vault.py sign-statement --derive
""",
    }


def _sign_rpc_scripts(build_qube: str = "blog-build") -> dict[str, str]:
    return {
        "onionblog.SignExportPubAsc": """#!/usr/bin/env bash
set -euo pipefail
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/sign.py export-public --armor --out -
""",
        "onionblog.SignExportPubGpg": """#!/usr/bin/env bash
set -euo pipefail
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/sign.py export-public --binary --out -
""",
        "onionblog.SignBundle": f"""#!/usr/bin/env python3
# Invoked with qrexec argument: <version>-<sde> (dom0 policy MUST be `ask` — N4 / M-4).
# M-4: pulls the unsigned tar DIRECTLY from {build_qube} via `onionblog.BuildFetchTar+<sde>`
# (ignoring blog-admin stdin completely) and REQUIRES mandatory operator confirmation showing
# version, file count, and exact manifest diff against the previous signed bundle.
import hashlib, json, os, re, subprocess, sys, tarfile, tempfile
from pathlib import Path

arg = sys.argv[1] if len(sys.argv) > 1 else ""
m = re.fullmatch(r"([0-9]+)-([0-9]+)", arg)
if not m:
    print(f"invalid SignBundle argument: {{arg!r}} (expected <version>-<sde>)", file=sys.stderr)
    sys.exit(2)
version, sde = m.group(1), m.group(2)

# Pull unsigned site tarball directly from air-gapped {build_qube}.
fetch = subprocess.run(
    ["qrexec-client-vm", "{build_qube}", f"onionblog.BuildFetchTar+{{sde}}"],
    capture_output=True,
    check=False,
    timeout=300,
)
if fetch.returncode != 0 or not fetch.stdout:
    err = fetch.stderr.decode("utf-8", errors="replace").strip()
    print(f"failed to fetch build tar from {build_qube}: {{err}}", file=sys.stderr)
    sys.exit(1)

tar_bytes = fetch.stdout
tar_sha = hashlib.sha256(tar_bytes).hexdigest()

# Inspect tar contents and compute diff against previous signed manifest.
cur_files = {{}}
with tempfile.NamedTemporaryFile(dir="/dev/shm", prefix="sign-in-", suffix=".tar", delete=False) as tf_out:
    tmp_tar = Path(tf_out.name)
    tf_out.write(tar_bytes)

try:
    with tarfile.open(tmp_tar, mode="r:") as tf:
        for member in tf.getmembers():
            if member.isreg():
                fobj = tf.extractfile(member)
                if fobj is not None:
                    cur_files[member.name.lstrip("./")] = hashlib.sha256(fobj.read()).hexdigest()

    prev_path = Path.home() / ".last_signed_manifest.json"
    prev_files = json.loads(prev_path.read_text(encoding="utf-8")) if prev_path.is_file() else {{}}
    added = sorted(set(cur_files) - set(prev_files))
    removed = sorted(set(prev_files) - set(cur_files))
    modified = sorted(k for k in (set(cur_files) & set(prev_files)) if cur_files[k] != prev_files[k])

    summary = (
        f"Sign Onion Blog Bundle v{{version}} (sde={{sde}})\\n"
        f"Source: {build_qube} (direct air-gapped pull)\\n"
        f"Files: {{len(cur_files)}} | Added: {{len(added)}} | Modified: {{len(modified)}} | Removed: {{len(removed)}}\\n"
        f"Tar SHA-256: {{tar_sha[:32]}}...\\n"
        f"Added: {{', '.join(added[:8]) or '(none)'}}\\n"
        f"Modified: {{', '.join(modified[:8]) or '(none)'}}\\n"
        f"Removed: {{', '.join(removed[:8]) or '(none)'}}"
    )

    if os.environ.get("ONIONBLOG_NONINTERACTIVE_TEST") != "1":
        confirmed = False
        if os.environ.get("DISPLAY") and subprocess.run(["which", "zenity"], capture_output=True).returncode == 0:
            z = subprocess.run(["zenity", "--question", "--title=Sign Onion Blog Bundle", f"--text={{summary}}"])
            confirmed = (z.returncode == 0)
        else:
            print("REFUSED: mandatory interactive confirmation (DISPLAY + zenity) unavailable in blog-sign", file=sys.stderr)
            sys.exit(1)
        if not confirmed:
            print("operator declined SignBundle confirmation", file=sys.stderr)
            sys.exit(1)

    env = dict(os.environ, PYTHONPATH="/opt/pocblog")
    with tmp_tar.open("rb") as fh:
        sign_proc = subprocess.run(
            ["python3", "/opt/op/sign.py", "sign-bundle", "--stdin-tar", "--version", version, "--sde", sde, "--out-tar-stdout"],
            stdin=fh,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            env=env,
            check=False,
        )
    if sign_proc.returncode != 0:
        sys.exit(sign_proc.returncode)
    prev_path.write_text(json.dumps(cur_files, indent=2, sort_keys=True) + "\\n", encoding="utf-8")
    sys.stdout.buffer.write(sign_proc.stdout)
finally:
    try:
        tmp_tar.unlink()
    except OSError:
        pass
""",
    }


def _build_rpc_scripts() -> dict[str, str]:
    build_cmd = """#!/usr/bin/env bash
# Invoked with qrexec argument: <sde>
set -euo pipefail
SDE="${1:-}"
if [[ ! "$SDE" =~ ^[0-9]+$ ]]; then
    echo "invalid SDE argument: $SDE" >&2
    exit 2
fi
exec env PYTHONPATH=/opt/pocblog python3 /opt/op/publish.py \\
    --src "$HOME/site" --out "$HOME/public" --sde "$SDE" --tar-stdout
"""
    return {
        "onionblog.BuildSite": build_cmd,
        "onionblog.BuildFetchTar": build_cmd,
        "onionblog.BuildWriteFile": """#!/usr/bin/env python3
# M-4: exact path token comes from the qrexec argument (visible in dom0's `ask` prompt),
# NOT from untrusted stdin JSON. Only `address_txt_asc` is permitted from blog-admin.
import sys
from pathlib import Path

ALLOWED_TARGETS = {
    "address_txt_asc": "static/address.txt.asc",
}

arg = sys.argv[1].strip() if len(sys.argv) > 1 else ""
rel = ALLOWED_TARGETS.get(arg)
if not rel:
    raise SystemExit(f"refusing BuildWriteFile for disallowed target token: {arg!r}")

data = sys.stdin.buffer.read(65536)
if not data.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"):
    raise SystemExit("refusing non-PGP-clearsigned payload for address.txt.asc")

site_root = (Path.home() / "site").resolve()
dest = (site_root / rel).resolve()
dest.relative_to(site_root)
dest.parent.mkdir(parents=True, exist_ok=True)
dest.write_bytes(data)
""",
    }


def _make_qube_installer(qube_role: str) -> str:
    return f"""#!/usr/bin/env bash
# Install Onion Blog qrexec RPC handlers inside {qube_role}
set -euo pipefail
SRC_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
sudo install -d -m 0755 /etc/qubes-rpc
for f in "$SRC_DIR"/onionblog.*; do
    [[ -f "$f" ]] || continue
    sudo install -m 0755 "$f" "/etc/qubes-rpc/$(basename "$f")"
done
echo "Installed qrexec RPC handlers for {qube_role}."
"""


def _make_admin_watch_systemd_unit() -> str:
    return """[Unit]
Description=Onion Blog balancer watchdog (alerts on loss; pass --auto-latch to auto-mark compromised)
After=network-online.target

[Service]
Type=simple
# H9 / N15: alert-only by default to prevent DoS-induced false latches; add `--auto-latch`
# only if you explicitly want automatic `compromised` latching on unplanned loss.
ExecStart=%h/.local/bin/blogctl --mode prod watch --duration 0 --auto-calibrate
Restart=on-failure
RestartPreventExitStatus=3
RestartSec=60

[Install]
WantedBy=default.target
"""


def _make_admin_rekey_systemd_units() -> tuple[str, str]:
    """Daily staggered front re-keying units (M-5: bounds undetected seized-front clone lifetime <= 24h)."""
    svc = """[Unit]
Description=Onion Blog staggered daily front re-key (bounds seized-front clone window <= 24h — M-5)
After=network-online.target

[Service]
Type=oneshot
ExecStart=%h/.local/bin/blogctl --mode prod rekey-fronts
"""
    timer = """[Unit]
Description=Daily staggered front re-key timer (M-5)

[Timer]
OnCalendar=daily
RandomizedDelaySec=2h
Persistent=true

[Install]
WantedBy=timers.target
"""
    return svc, timer


def render_whonix_onion_grater_profile(admin_qube: str = "blog-admin") -> str:
    """Least-privilege onion-grater filter for a dedicated sys-whonix-blog gateway (N15 / L-9).

    IMPORTANT (L-9):
    - Give `blog-admin` its own dedicated Whonix-Gateway (`sys-whonix-blog`, cloned from `sys-whonix`)
      so `*.auth_private` files in `/var/lib/tor/onion-auth/` are isolated from unrelated workstations.
    - Replace `10.137.0.XX` with `blog-admin`'s exact Qubes VM IP (`qvm-prefs blog-admin ip`).
    - Allows ONLY `GETINFO version` (required by `stem`), `HSFETCH <56-char-v3>`, and
      `HS_DESC` / `HS_DESC_CONTENT` events. Denies `SETCONF`, `ADD_ONION`, `SIGNAL`, etc.
    """
    return f"""---
# Install on dedicated gateway `sys-whonix-blog` at:
#   /usr/local/etc/onion-grater-add.d/40-onionblog-{admin_qube}.yml
# Replace 10.137.0.XX below with `qvm-prefs {admin_qube} ip`, then run:
#   sudo systemctl restart onion-grater
# Place `*.auth_private` files in sys-whonix-blog's ClientOnionAuthDir and reload Tor.
- hosts:
    - '10.137.0.XX'
  commands:
    GETINFO:
      - 'version'
    HSFETCH:
      - '[a-z2-7]{{56}}'
  events:
    HS_DESC:
      suppress: false
    HS_DESC_CONTENT:
      suppress: false
"""


def generate_qubes_kit(
    out_dir: Path,
    *,
    admin_qube: str = "blog-admin",
    build_qube: str = "blog-build",
    sign_qube: str = "blog-sign",
    vault_qube: str = "blog-vault",
) -> dict[str, Any]:
    """Generate complete Qubes OS dom0 policy, per-qube RPC scripts, and admin/Tails config templates."""
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. dom0 policy + installer
    dom0_dir = out_dir / "dom0"
    dom0_dir.mkdir(exist_ok=True)
    policy_path = dom0_dir / "30-onion-blog.policy"
    policy_path.write_text(
        render_dom0_policy(
            admin_qube=admin_qube,
            build_qube=build_qube,
            sign_qube=sign_qube,
            vault_qube=vault_qube,
        ),
        encoding="utf-8",
    )
    dom0_install = dom0_dir / "install-dom0.sh"
    dom0_install.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sudo install -m 0644 "$DIR/30-onion-blog.policy" /etc/qubes/policy.d/30-onion-blog.policy
echo "Installed /etc/qubes/policy.d/30-onion-blog.policy"
""",
        encoding="utf-8",
    )
    os.chmod(dom0_install, 0o755)

    # 2. Per-qube RPC directories
    qube_sets = {
        vault_qube: _vault_rpc_scripts(),
        sign_qube: _sign_rpc_scripts(build_qube=build_qube),
        build_qube: _build_rpc_scripts(),
    }
    written_rpcs: dict[str, list[str]] = {}
    for qname, scripts in qube_sets.items():
        qdir = out_dir / qname
        qdir.mkdir(exist_ok=True)
        names: list[str] = []
        for sname, sbody in scripts.items():
            sp = qdir / sname
            sp.write_text(sbody, encoding="utf-8")
            os.chmod(sp, 0o755)
            names.append(sname)
        inst = qdir / "install.sh"
        inst.write_text(_make_qube_installer(qname), encoding="utf-8")
        os.chmod(inst, 0o755)
        written_rpcs[qname] = sorted(names)

    # 3. blog-admin config.json + watchdog & daily rekey systemd user units
    admin_dir = out_dir / admin_qube
    admin_dir.mkdir(exist_ok=True)
    qubes_cfg = {
        "mode": "qubes",
        "admin_home": "~/.onionblog",
        "tor_socks": "127.0.0.1:9050",
        "tor_control_host": "127.0.0.1",
        "tor_control_port": 9051,
        "vault_qube": vault_qube,
        "sign_qube": sign_qube,
        "build_qube": build_qube,
        "fronts": ["front1", "front2", "front3", "front4"],
        "active_balancer": "balancer",
        "slot_seconds": 86400,
        "admin_timeout_s": 1800,
        "service_manager": "systemd",
    }
    (admin_dir / "config.json").write_text(json.dumps(qubes_cfg, indent=2) + "\n", encoding="utf-8")
    (admin_dir / "onionblog-watch.service").write_text(_make_admin_watch_systemd_unit(), encoding="utf-8")
    rekey_svc, rekey_timer = _make_admin_rekey_systemd_units()
    (admin_dir / "onionblog-rekey.service").write_text(rekey_svc, encoding="utf-8")
    (admin_dir / "onionblog-rekey.timer").write_text(rekey_timer, encoding="utf-8")

    # 3b. Dedicated sys-whonix-blog least-privilege onion-grater profile (N15 / L-9)
    whonix_dir = out_dir / "sys-whonix"
    whonix_dir.mkdir(exist_ok=True)
    whonix_profile = whonix_dir / f"40-onionblog-{admin_qube}.yml"
    whonix_profile.write_text(render_whonix_onion_grater_profile(admin_qube), encoding="utf-8")

    # 4. Tails offline workstation template config
    tails_dir = out_dir / "tails"
    tails_dir.mkdir(exist_ok=True)
    tails_cfg = {
        "mode": "tails",
        "admin_home": "~/.onionblog",
        "transfer_dir": "/media/amnesia/ONIONBLOG-TRANSFER",
        "tor_socks": "127.0.0.1:9050",
        "tor_control_host": "127.0.0.1",
        "tor_control_port": 9051,
        "fronts": ["front1", "front2", "front3", "front4"],
        "active_balancer": "balancer",
        "slot_seconds": 86400,
        "admin_timeout_s": 1800,
        "service_manager": "systemd",
    }
    (tails_dir / "config.json").write_text(json.dumps(tails_cfg, indent=2) + "\n", encoding="utf-8")
    pin_keys_sh = tails_dir / "pin-keys.sh"
    pin_keys_sh.write_text(
        """#!/usr/bin/env bash
# Key-ceremony trust-anchor pinner for Multi-Device Tails mode (Low-3 / L-F).
# Copies identity.gpg and content.gpg from the initial key-ceremony transfer USB into
# ~/.onionblog/keys/ and displays their PGP fingerprints for out-of-band verification.
set -euo pipefail
TRANSFER_DIR="${1:-/media/amnesia/ONIONBLOG-TRANSFER}"
DEST_DIR="${HOME}/.onionblog/keys"
install -d -m 0700 "$DEST_DIR"
for f in identity.gpg content.gpg; do
    if [[ ! -f "${TRANSFER_DIR}/${f}" ]]; then
        echo "Missing ${TRANSFER_DIR}/${f}" >&2
        exit 1
    fi
    echo "=== ${f} fingerprint (verify against offline vault/sign!) ==="
    gpg --show-keys --with-fingerprint "${TRANSFER_DIR}/${f}"
    install -m 0644 "${TRANSFER_DIR}/${f}" "${DEST_DIR}/${f}"
done
for f in identity.asc content.asc; do
    if [[ -f "${TRANSFER_DIR}/${f}" ]]; then
        install -m 0644 "${TRANSFER_DIR}/${f}" "${DEST_DIR}/${f}"
    fi
done
echo "Pinned trust anchors in ${DEST_DIR}. Wipe the transfer USB after verification."
""",
        encoding="utf-8",
    )
    os.chmod(pin_keys_sh, 0o755)

    return {
        "out_dir": str(out_dir),
        "dom0_policy": str(policy_path),
        "qube_rpcs": written_rpcs,
        "admin_config": str(admin_dir / "config.json"),
        "whonix_onion_grater": str(whonix_profile),
        "tails_config": str(tails_dir / "config.json"),
    }
