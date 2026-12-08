# `ops/blogctl` — Stateless As-Code Deployment & Operations CLI

`ops/blogctl` is a zero-dependency (Python stdlib-only) operator CLI that manages both the **local Docker PoC** (`--mode poc`) and **production fleets** (`--mode prod` over Qubes OS `qrexec` or Tails offline transfer) from a single declarative, public-only **`fleet.json`**.

See [../README.md](../README.md), [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md), and [../docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md) for the full architecture and walkthrough.

## Declarative As-Code Workflow

```bash
# Generate stateless Debian 13 #cloud-config images for disposable VPSes
ops/blogctl cloud-init --role both --out ./vps-init --captcha-bin /path/to/endgame-captcha

# Or generate standalone tarball kits if your provider lacks cloud-init
ops/blogctl bootstrap-bundle --role both --out ./vps-kits --captcha-bin /path/to/endgame-captcha

# Export an existing cluster into a public-only fleet.json (zero secrets)
ops/blogctl export-spec --out fleet.json

# Preview & converge fleet topology, per-host keys, known_hosts, policy, and balancer config
ops/blogctl diff --spec fleet.json
ops/blogctl apply --spec fleet.json --out ./lockdown
```

## Command Summary

| Command | Purpose |
|---|---|
| `ops/blogctl up [--build] [--reset]` | One-command PoC bring-up (provision → load key → register fronts → publish v1 → status). |
| `ops/blogctl down [--all]` | Stop PoC containers cleanly (`--all` also stops `tornet`). |
| `ops/blogctl status [--json]` | Single-glance dashboard: fronts, self-checks, versions, balancer, `dropped.json`, master descriptor intro points. |
| `ops/blogctl export-spec [--out fleet.json]` | Export live fleet topology into a declarative public-only `fleet.json`. |
| `ops/blogctl diff --spec fleet.json` | Read-only reconciliation plan against `fleet.json` (exit `0` if in sync, `1` if drift). |
| `ops/blogctl apply --spec fleet.json [--out ./dir] [--dry-run]` | Converge fleet to `fleet.json`: prune removed hosts, enroll new/replaced hosts, merge & apply `/etc/onionblog/front.env` policy (rendering `torrc-public` in-place and reloading `tor-public` via SIGHUP on systemd), rotate health auth if balancer changed, and re-register balancer. Refuses if balancer is latched `compromised`. |
| `ops/blogctl cloud-init --role front\|balancer\|both --out ./dir` | Generate self-contained stateless Debian 13 `#cloud-config` YAML (embeds SHA-256 verified kit). |
| `ops/blogctl bootstrap-bundle --role front\|balancer\|both --out ./dir` | Generate standalone Debian 13 hardening/systemd tarball + `SHA256SUMS` (with `cap.lua` CSPRNG patch & production deltas). |
| `ops/blogctl qubes-setup --out ./dir` | Generate Qubes `dom0` policy (all vault RPCs = `ask`), per-qube RPC handlers, admin watchdog unit, and Tails templates. |
| `ops/blogctl verify-endgame --archive ... [--sig ... --keyring ...]` | Automate Production Gate #2: SHA-256, `gpgv`, and line-by-line diff against `poc/endgame/kept/`. |
| `ops/blogctl new-post --title "..." [--slug ...]` | Scaffold a clean UTC Markdown post in the `build` compartment. |
| `ops/blogctl publish [--version N] [--sde EPOCH]` | Build, leak-check, sign, and atomically SFTP-upload bundle (auto-increments version). |
| `ops/blogctl verify` | Weekly integrity probe: cross-front SHA-256 match + `gpgv` check of `address.txt.asc` and every post's `source.md.asc`. |
| `ops/blogctl upgrade [--front ...] [--dry-run]` | Rolling OS security upgrade strictly 1 front at a time with automatic reboot + re-registration. |
| `ops/blogctl enroll --name ... --role ... --enrollment file.json` | Imperative single-node enrollment & public lockdown script generation. |
| `ops/blogctl register-fronts [--rekey frontN\|all]` | Collect instance onions over SSH and update balancer `fronts.json` + `config.yaml`. Refuses if latched `compromised`. |
| `ops/blogctl rekey-fronts [--front ...]` | Staggered one-by-one front re-keying (bounds undetected seized-front live clone window `<= 24 h`). |
| `ops/blogctl replace-front <front> [--rekey-only \| --enrollment ...]` | One-command rekey or full replacement of a seized/dropped front. |
| `ops/blogctl reboot-balancer` | Fail-closed planned balancer reboot (600 s window + vault → tmpfs pipe). Refuses if `compromised`. |
| `ops/blogctl latch` | Manually latch `state/balancer_status=compromised`, immediately halting all balancer ops until `move-address`. |
| `ops/blogctl move-address --confirmed --target <new-balancer>` | Fail-closed address move to offline backup onion key on a never-used replacement balancer (e.g. `balancer-b`, `balancer-c`) + signed statement + publish + permanent burn of old balancer. |
| `ops/blogctl watch [--auto-calibrate] [--auto-latch] [--notify-cmd "..."]` | Auto-calibrating balancer watchdog (alerts by default; pass `--auto-latch` to mark `compromised` on loss). |
| `ops/blogctl drill --month 1\|2\|3\|4\|all` | Run monthly rotating operational drills. |
| `ops/blogctl test [--checks-only \| --past-checkpoint]` | Run PoC unit tests and check/scenario suite. |
