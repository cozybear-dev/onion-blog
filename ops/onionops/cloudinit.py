"""Stateless cloud-init user-data generator for zero-touch Debian 13 VPS provisioning.

Generates a single `#cloud-config` YAML file (`front-cloud-init.yaml` or
`balancer-cloud-init.yaml`) that embeds the verified bootstrap kit (base64 + gzip)
directly inside user-data and runs `install.sh` automatically on first boot.

Result: launching a fresh, hardened, disposable Debian 13 front or balancer requires
ZERO manual SSH commands — paste the cloud-init YAML at VPS creation, copy the
emitted `/root/enrollment.json` into `fleet.json`, and run `blogctl apply`.
"""

from __future__ import annotations

import base64
import textwrap
from pathlib import Path
from typing import Any

from onionops.bootstrap import build_bootstrap_bundle
from onionops.transport import POC_DIR


def generate_cloud_init(
    role: str,
    out_dir: Path,
    *,
    poc_dir: Path = POC_DIR,
    captcha_bin: Path | None = None,
    allow_bootstrap_ssh: bool = False,
    bootstrap_ssh_port: int = 22,
) -> dict[str, Any]:
    """Generate a self-contained Debian 13 `#cloud-config` YAML for *role*."""
    if role not in {"front", "balancer"}:
        raise ValueError(f"role must be 'front' or 'balancer', got {role!r}")

    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    kit_info = build_bootstrap_bundle(
        role,
        out_dir,
        poc_dir=poc_dir,
        captcha_bin=captcha_bin if role == "front" else None,
        include_captcha_source=False,
    )
    tarball_path = Path(kit_info["tarball"])
    tarball_b64 = base64.b64encode(tarball_path.read_bytes()).decode("ascii")
    indented_b64 = textwrap.indent("\n".join(textwrap.wrap(tarball_b64, 76)), "      ")

    install_flags = (
        f"--allow-bootstrap-ssh --bootstrap-ssh-port {bootstrap_ssh_port}"
        if allow_bootstrap_ssh
        else ""
    )

    yaml_text = f"""#cloud-config
# Stateless Debian 13 bootstrap for Anonymous Onion Blog ({role})
# Zero secrets embedded. Verifies SHA-256 before unpacking and running install.sh.
#
# Next step after first boot:
#   1. Read /root/enrollment.json via provider console (or temporary bootstrap SSH).
#   2. Add/replace this node in fleet.json and run: ops/blogctl apply --spec fleet.json --out ./apply
#   3. Run apply-public-<name>.sh on this VPS to finalize zero-inbound lockdown.

timezone: UTC
package_update: false
package_upgrade: false

write_files:
  - path: /root/onionblog-{role}-bootstrap.tar.gz
    encoding: b64
    permissions: '0600'
    owner: root:root
    content: |
{indented_b64}
  - path: /root/onionblog-{role}-bootstrap.tar.gz.sha256
    permissions: '0600'
    owner: root:root
    content: |
      {kit_info["sha256"]}  /root/onionblog-{role}-bootstrap.tar.gz

runcmd:
  - [bash, -ec, "sha256sum -c /root/onionblog-{role}-bootstrap.tar.gz.sha256"]
  - [bash, -ec, "mkdir -p /tmp/onionblog-kit && tar xzf /root/onionblog-{role}-bootstrap.tar.gz -C /tmp/onionblog-kit"]
  - [bash, -ec, "bash /tmp/onionblog-kit/onionblog-{role}-bootstrap/install.sh {install_flags}".strip()]
  - [bash, -ec, "rm -rf /tmp/onionblog-kit /root/onionblog-{role}-bootstrap.tar.gz /root/onionblog-{role}-bootstrap.tar.gz.sha256"]
"""
    # Fix the tiny Python-style .strip() that shouldn't appear in YAML!
    cmd_str = f"bash /tmp/onionblog-kit/onionblog-{role}-bootstrap/install.sh"
    if install_flags:
        cmd_str = f"{cmd_str} {install_flags}"
    yaml_text = yaml_text.replace(
        f'- [bash, -ec, "bash /tmp/onionblog-kit/onionblog-{role}-bootstrap/install.sh {install_flags}".strip()]',
        f'- [bash, -ec, "{cmd_str}"]',
    )

    ci_path = out_dir / f"onionblog-{role}-cloud-init.yaml"
    ci_path.write_text(yaml_text, encoding="utf-8")
    size_bytes = ci_path.stat().st_size
    size_warning: str | None = None
    if size_bytes > 65536:
        size_warning = (
            f"cloud-init user-data is {size_bytes} bytes (exceeds common 16-64 KB cloud-init user-data limits); "
            f"transfer {tarball_path.name} + SHA256SUMS directly via `bootstrap-bundle` instead."
        )
    elif size_bytes > 16384:
        size_warning = (
            f"cloud-init user-data is {size_bytes} bytes (exceeds 16 KB user-data limit on some providers; use `bootstrap-bundle` if rejected)."
        )

    return {
        "role": role,
        "cloud_init_yaml": str(ci_path),
        "bytes": size_bytes,
        "exceeds_16kb": size_bytes > 16384,
        "exceeds_64kb": size_bytes > 65536,
        "size_warning": size_warning,
        "embedded_kit_sha256": kit_info["sha256"],
        "allow_bootstrap_ssh": allow_bootstrap_ssh,
    }
