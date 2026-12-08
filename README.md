# Anonymous Onion Blog (Onionbalance + EndGame)

A flood-resistant, **assume-breach**, **stateless as-code** Tor v3 onion blog built with **Tor Project Onionbalance**, audited **EndGame V3**, **full Vanguards**, **Hugo** static sites, and a 4-compartment anonymous operator pipeline.

Designed for a **nation-state threat model** where:
- **Staying up under Tor-layer and web-layer DDoS floods** is priority #1.
- **Any single server can be seized, imaged, or cloned** without exposing the author or taking down the site.
- **Servers are disposable and stateless** (instance onion keys, EndGame cookie keys, and all logs live strictly in RAM `tmpfs`; fleets converge declaratively from a single public-only `fleet.json`).

> **Opsec note:** Never copy throwaway PoC keys, themes, or posts to production — re-fetch pinned sources fresh on your anonymous workstation.

---

## Architecture at a Glance

```mermaid
flowchart TB
    Reader["Reader (Tor Browser)"] -->|"Master .onion (v3)"| TorNet["Tor Network (HSDirs / Intro Points)"]

    subgraph Fleet["5 Independent Monero-Paid Debian 13 VPSes (Zero Public Inbound Ports)"]
        direction LR
        subgraph Fronts["4 Stateless Disposable Fronts (4 Providers / 4 Countries)"]
            F1["front1\nTor (public + vanguards)\n→ EndGame (nginx/Lua/Rust captcha)\n→ Static HTML\nIsolated admin Tor (SSH/SFTP)"]
            F2["front2\n(same stack,\nown tmpfs keys)"]
            F3["front3\n(same stack,\nown tmpfs keys)"]
            F4["front4\n(same stack,\nown tmpfs keys)"]
        end
        Bal["balancer (5th Provider)\nTor + Onionbalance 0.2.4 + guard.py\nMaster key in tmpfs ONLY\nNo public onion (admin Tor only)"]
    end

    TorNet -->|"2 intro pts / front\n(8 total in master desc)"| F1 & F2 & F3 & F4
    Bal -.->|"Publishes master descriptor"| TorNet
    Bal -.->|"Polls /status via client-auth health onion"| F1 & F2 & F3 & F4

    subgraph Workstation["Anonymous Operator Workstation (Qubes + Whonix or Multi-Device Tails)"]
        Build["blog-build\n(No net, No keys)\nHugo + mat2 + leakcheck"]
        Sign["blog-sign\n(No net)\nContent PGP key"]
        Vault["blog-vault\n(No net, dom0 'ask')\nIdentity PGP + Master/Backup keys"]
        Admin["blog-admin\n(Tor via Bridges)\nPer-host SSH & .auth_private\nops/blogctl + fleet.json"]
        Build -->|"public tar"| Sign
        Sign -->|"bundle-N.tar + .sig"| Admin
        Vault -.->|"dom0 ask pipe\n(planned reboot / move only)"| Admin
    end

    Admin -->|"Tor admin SSH / SFTP\n(pinned host keys + client auth)"| F1 & F2 & F3 & F4 & Bal
```

For full diagrams and internals of **both the Docker PoC and Production**, see:
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — Complete architecture of the PoC (private `tornet`, `egress`, containers) and Production (Qubes/Tails compartments, stateless VPS design, key hierarchy, attack/failure state machines).
- **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)** — End-to-end **as-code, stateless production deployment guide** (`cloud-init` → `fleet.json` → `blogctl apply` → Day-2 maintenance).
- **[ops/README.md](ops/README.md)** — Command reference for `ops/blogctl`.
- **[poc/results/SUMMARY.md](poc/results/SUMMARY.md)** — Measured PoC verification results across all non-flood scenarios.
- **[poc/audit/endgame.md](poc/audit/endgame.md)** — Line-by-line EndGame V3 security audit.

---

## Repository Layout

```text
.
├── docs/
│   ├── ARCHITECTURE.md                              # Complete PoC + Production architecture overview
│   ├── DEPLOYMENT.md                                # Stateless as-code production deployment guide
│   └── superpowers/
│       ├── specs/2026-11-27-onion-blog-design.md    # Approved threat model & design spec
│       ├── plans/2026-11-27-onion-blog-poc.md       # Local Docker PoC build & test plan
│       └── plans/2026-12-02-onion-blog-production.md# Production checklist & deltas
├── ops/                                             # Unified as-code deployment & Day-2 CLI (stdlib-only)
│   ├── blogctl                                      # Executable CLI entrypoint (PoC + Qubes + Tails)
│   ├── fleet.example.json                           # Declarative public-only fleet specification
│   ├── onionops/
│   │   ├── transport.py                             # PoC (Docker) / Qubes (qrexec) / Tails transport layer
│   │   ├── bootstrap.py                             # Self-contained Debian 13 hardening & systemd kit builder
│   │   ├── cloudinit.py                             # Stateless #cloud-config YAML generator for disposable VPSes
│   │   ├── reconcile.py                             # Declarative fleet reconciler (export-spec / diff / apply)
│   │   ├── qubes.py                                 # Qubes dom0 policy & qrexec RPC generator + Tails helpers
│   │   ├── verify_endgame.py                        # Dread EndGameV3.tar.gz SHA-256 + gpgv + diff gate checker
│   │   ├── fleet.py                                 # status, publish, verify, upgrade, replace, reboot, watch, drill
│   │   └── cli.py                                   # Argument parser & command dispatch
│   └── tests/test_onionops.py                       # Unit test suite
├── poc/                                             # Local offline Docker PoC (private tornet) & verification suite
│   ├── compose.yaml                                 # Private tornet + 4 fronts + balancer + 4 op-* + reader + rogue
│   ├── egress/                                      # Bridge-only Tor proxy for fetching pinned upstream sources
│   ├── tornet/                                      # Private 3-authority + 15-relay offline Tor network
│   ├── front/                                       # Front container (Tor public+admin, EndGame, vanguards, activate, selfcheck)
│   ├── balancer/                                    # Balancer container (Tor, Onionbalance 0.2.4, guard.py)
│   ├── operator/                                    # 4 isolated operator containers (build, sign, admin, vault)
│   ├── endgame/                                     # Audited EndGame V3 pinned commit + vendored Rust/Lua deps
│   ├── lib/pocblog/                                 # Shared stdlib library (bundle, clientauth, descriptors, introcheck, leakcheck)
│   ├── runbooks/                                    # Low-level PoC host runbooks
│   ├── scenarios/                                   # Automated attack & failure scenarios (s1, s4–s9, run_all, summary)
│   ├── audit/endgame.md                             # Line-by-line audit note
│   └── results/SUMMARY.md                           # Recorded scenario results & package versions
└── poc-live/                                        # Second PoC on the REAL public Tor network (100% bridge-only, no floods)
    ├── compose.yaml                                 # 4 fronts + balancer + 4 op-* + reader via obfs4 bridges
    ├── config/                                      # Public-Tor bridge torrc, vanguards L3=8, non-testnet Onionbalance
    ├── provision_live.py                            # Bridge-enforced throwaway provisioner
    ├── verify_live.py                               # Live bridge check + public-Tor EndGame HTTP fetch test
    └── README.md                                    # Quick-start guide for opening the live .onion in Tor Browser
```

---

## Quick Start: Local PoC

Everything runs offline on a private Docker Tor network (`poc_tornet`) with zero traffic touching public Tor:

```bash
# 1. One-command bring-up (provision keys, load balancer tmpfs, register 4 fronts, publish v1)
ops/blogctl up

# 2. Check full fleet health, self-checks, versions, and master descriptor intro points
ops/blogctl status

# 3. Export the live PoC cluster as a declarative fleet.json and verify zero drift
ops/blogctl export-spec --out /tmp/poc-fleet.json
ops/blogctl diff --spec /tmp/poc-fleet.json

# 4. Write & publish a new post (auto-increments bundle version, leak-checks, signs, uploads)
ops/blogctl new-post --title "First Update" --body "Published via blogctl."
ops/blogctl publish

# 5. Run cryptographic integrity probe & monthly drills
ops/blogctl verify
ops/blogctl drill --month 4    # leak-check regression test (plants fake key in temp copy, verifies refusal)

# 6. Run unit tests & PoC checks
python3 -m unittest discover -s ops/tests -v
ops/blogctl test --checks-only
```

---

## Quick Start: Live Public-Tor PoC (`poc-live/`)

Runs the **exact same 4-front Onionbalance + EndGame stack** on the **real public Tor network** strictly through your private `obfs4` bridges (`~/.local/share/onion-poc/bridges.conf`) with throwaway keys and zero flood traffic — see [poc-live/README.md](poc-live/README.md):

```bash
# Bring up on real public Tor (prints a real http://<master>.onion/ URL you can open in Tor Browser!)
ops/blogctl --mode live up

# Verify every Tor daemon has UseBridges=1 and fetch EndGame's queue page over real Tor
python3 poc-live/verify_live.py

# Check live fleet status & cryptographic manifest/post signatures
ops/blogctl --mode live status
ops/blogctl --mode live verify

# Tear down cleanly when finished
ops/blogctl --mode live down --all
```

---

## Quick Start: Stateless Production Deploy (As-Code)

Perform these steps on your **anonymous Qubes + Whonix (or Tails) workstation** with freshly fetched sources:

```bash
# 1. Production Gate #2: verify Dread's signed EndGameV3.tar.gz against audited files
ops/blogctl verify-endgame \
  --archive /path/to/EndGameV3.tar.gz \
  --sig /path/to/EndGameV3.tar.gz.asc \
  --keyring /path/to/paris.gpg

# 2. Generate Qubes dom0 qrexec policy (vault = 'ask') & per-qube RPC handlers
ops/blogctl qubes-setup --out ./qubes-kit

# 3. Generate stateless Debian 13 #cloud-config files (embeds hardened OS + systemd + patched cap.lua)
ops/blogctl cloud-init --role both --out ./vps-init --captcha-bin /path/to/endgame-captcha

# 4. Boot 5 Monero-paid Debian 13 VPSes with front/balancer cloud-init YAML
#    Copy each VPS's /root/enrollment.json (public data only) into fleet.json

# 5. Declaratively converge the entire fleet (generates per-host keys, pins known_hosts, emits lockdown scripts)
ops/blogctl --mode prod diff --spec fleet.json
ops/blogctl --mode prod apply --spec fleet.json --out ./lockdown

# 6. Run each generated apply-public-<name>.sh on its VPS (installs public keys + zero-inbound nftables)
#    Then converge balancer registration & publish v1:
ops/blogctl --mode prod apply --spec fleet.json
ops/blogctl --mode prod publish --version 1
ops/blogctl --mode prod status
ops/blogctl --mode prod verify
```

Replacing a seized or outdated front is completely stateless: spin up a new VPS with `onionblog-front-cloud-init.yaml`, swap its 3 public fields in `fleet.json`, run `ops/blogctl --mode prod apply --spec fleet.json --out ./lockdown`, apply the public lockdown script, and destroy the old VPS.

---

## Verified PoC Results

Full measurements live in [poc/results/SUMMARY.md](poc/results/SUMMARY.md):

| Scenario | Result | Verified Behavior |
|---|---|---|
| `s1_baseline` | **PASS** | 50/50 (100%), median `0.367s`, **8 intro points** in master descriptor (2 per front), EndGame captcha flow |
| `s4_seizure` | **PASS** | `front3` SIGKILLed: 50/50 (100%), median `0.400s`; 65 files scanned, **0 disallowed secrets**, **0 `/var/log` leaks** |
| `s5_stolen_key` | **PASS** | Cloned front key dropped in **`194.9s`** (front alive) and **`41.09s`** (front seized/stopped); limit `<= 900s` |
| `s6_balancer_loss` | **PASS** | Planned reboot 20/20; expired window refused (`rc=4`); unplanned kill detected in **`90.7s`**, permanently marked `compromised` |
| `s7_address_move` | **PASS** | Fail-closed without `--confirmed`; moved to `balancer-b` + fresh backup; signed `/address.txt.asc` verified, forged hijack rejected |
| `s8_content` | **PASS** | Slot-gated activation (0/4 pre-slot, 4/4 post-slot); unsigned/tampered/rollback/untrusted rejected; cross-front isolation verified |
| `s9_leaks` | **PASS** | Deterministic tar (all mtimes == SDE), 0 secrets/leaks; planted `hs_ed25519_secret_key` and PEM blocked (`rc=2`) |
| `s1b`, `s2`, `s3` | **SKIPPED** | Flood scenarios wired in `run_all.py` / `summary.py`; run automatically once an owner-supplied `poc/flood/` load driver is added |
