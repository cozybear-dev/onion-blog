# Onion Blog PoC Results Summary

- **Generated:** `2026-12-02T10:17:29Z`
- **Tally:** 7 PASS, 0 FAIL, 3 SKIPPED
- **PoC thresholds:** flood/availability PASS >= 80% success & median <= 3.0x baseline; stolen-key drop <= 900s; activation slot = 300s (prod: 86400s); admin timeout = 180s (prod: 1800s)

## Scenario Results

| Scenario | Status | Key Numbers |
|---|---|---|
| `s1_baseline` | PASS | 50/50 (100.0%), median 0.367s, p90 0.675s; intro points 8 (front1:2, front2:2, front3:2, front4:2); index 889 B |
| `s1b_break_level` | SKIPPED (poc/flood not installed) | Not run — requires owner-supplied `poc/flood` load driver |
| `s2_web_flood` | SKIPPED (poc/flood not installed) | Not run — requires owner-supplied `poc/flood` load driver |
| `s3_tor_flood` | SKIPPED (poc/flood not installed) | Not run — requires owner-supplied `poc/flood` load driver |
| `s4_seizure` | PASS | kill front3: 50/50 (100.0%), median 0.400s, p90 0.537s; scanned 65 files (16 diff + 49 persist); 0 disallowed (6 allowed), 0 absent-secret & 0 `/var/log` violations |
| `s5_stolen_key` | PASS | Part A (front present): 194.9s (`DROP_SELF_REPORTED_MISMATCH`); Part B (front gone): 41.09s (`DROP_UNREPORTED_INTRO_POINTS`); limit <= 900s |
| `s6_balancer_loss` | PASS | planned reboot 20/20 (100.0%), median 0.390s, p90 0.568s; expired window rc=4; unplanned kill cached 10/10 (100.0%), median 0.329s, p90 0.494s; republish 30.0s (timeout 90s), detected in 90.7s (rc=3), post-compromise reprovision rc=3 |
| `s7_address_move` | PASS | unconfirmed move rc=2; moved to `balancer-b` (bundle v3); statement verified=True; forged hijack rejected (`gpgv` rc=2); new master 8 intro points across 4 fronts |
| `s8_content` | PASS | v1->v2 slot gating (0/4 pre-slot, 4/4 post-slot); 4 rejected (rollback, tampered, unsigned, untrusted_key); front1->front2 admin probe blocked (rc=1); 0 unexpected secret findings |
| `s9_leaks` | PASS | clean build: 18 members, 0 secrets, 0 leaks, 0 mtime mismatches (SDE=1767225600); planted PEM blocked (rc=2), planted `hs_ed25519_secret_key` blocked (rc=2) |

## Tor-Layer Defense Selection (`s3_defenses.json`)

Not run (`poc/flood` not installed; all defenses currently enabled by default in `compose.yaml`: `INTRO_DOS=1, POW_QUEUE=1, VANGUARDS=1`).

- **Observed compatibility:** `vanguards 0.4.0-dev1` (pinned commit `6aea6ce32b06098a597f4203ec3fbb06a0859bab`, fetched over `egress` Tor because Debian 13 `trixie` dropped the `vanguards` apt package) runs cleanly alongside `tor 0.4.9.15-0+deb13u1` on all 4 fronts.
- **Selection criteria (when `s3_tor_flood` runs):** keep a defense if it raises success by >= 10 percentage points or cuts median latency by >= 25%; keep `vanguards` unless it costs > 10 percentage points of success.

## Onionbalance Intro-Point Count

- **Master descriptor total intro points (`s1_baseline` & `intro_points.json`):** **8**
- **Published per front in master descriptor:** `front1`: 2, `front2`: 2, `front3`: 2, `front4`: 2
- **Own intro points per front (`HiddenServiceNumIntroductionPoints 3`):** `front1`: 3, `front2`: 3, `front3`: 3, `front4`: 3
- **Post-move master descriptor (`s7_address_move`):** **8** (`front1`: 2, `front2`: 2, `front3`: 2, `front4`: 2)

## Stolen-Key Time-to-Drop (`s5_stolen_key.json`)

| Case | Time to Drop | Guard Reason | Rogue Intro Points | Threshold |
|---|---|---|---|---|
| Part A (real front present) | **194.9s** | `DROP_SELF_REPORTED_MISMATCH` | 6 | <= 900s |
| Part B (real front stopped/seized) | **41.09s** | `DROP_UNREPORTED_INTRO_POINTS` | 3 | <= 900s |

## Balancer Loss Detection & Residual Risk (`s6_balancer_loss.json`)

- **Observed normal master descriptor republish interval:** `30.0s`
- **Configured republish timeout (`3 x observed`):** `90s`
- **Admin unreachable timeout (PoC):** `180s` (production: `1800s` / 30 min)
- **Unplanned balancer kill detection:** `90.7s` (`watch_balancer.py` exit `3`, `LOSS: master descriptor not republished`, status set to `compromised`)
- **Fail-closed re-provisioning gates:** restart without open window refused (exit `4`); re-provision after compromise refused (exit `3`)

### Admin-Key Impersonation Mitigation & Residual Risk (Spec §6.2 / §11)

- `op-admin` pins every machine's SSH host key at provisioning (`StrictHostKeyChecking yes`), preventing an attacker without the host's pinned SSH key from impersonating a machine.
- Master-key re-provisioning (`reprovision_master.py --key master`) is restricted to an explicit **600 s planned-reboot window** opened by the operator immediately before a planned reboot; any unplanned loss or expired window fails closed and requires an operator-confirmed address move (`move_address.py --confirmed`).
- **Residual risk:** A balancer disk seized **inside** that 600 s planned-reboot window (exposing its pinned SSH host key while the window is open) could still receive the master key if re-provisioned before the operator notices. Outside that 600 s window, re-provisioning is blocked and unplanned loss triggers an address move.

## Installed Package & Tool Versions

### Pinned Upstream Commits (Fetched Over `egress` Tor)

- **EndGame (`akshzyx/EndGame`):** `c052a294b0d6bd3169c7cafdb43a89da1582de9d` (`poc/endgame/PINNED_COMMIT`)
- **vanguards (`mikeperry-tor/vanguards`):** `0.4.0-dev1` at `6aea6ce32b06098a597f4203ec3fbb06a0859bab` (`poc/front/vanguards/PINNED_COMMIT`)

### `poc/results/versions.txt`

```text
# Installed package versions (dpkg-query -W)

[poc-balancer]
tor	0.4.9.15-0+deb13u1
onionbalance	0.2.4-0.2

[poc-base]
tor	0.4.9.15-0+deb13u1

[poc-base: tor --list-modules]
relay: yes
dirauth: yes
dircache: yes
pow: yes

[poc-front]
tor	0.4.9.15-0+deb13u1

[poc-op-admin]
tor	0.4.9.15-0+deb13u1

[poc-op-build]
tor	0.4.9.15-0+deb13u1
hugo	0.131.0-1

[poc-op-sign]
tor	0.4.9.15-0+deb13u1

[poc-op-vault]
tor	0.4.9.15-0+deb13u1
onionbalance	0.2.4-0.2

[poc-reader]
tor	0.4.9.15-0+deb13u1

[poc-tornet]
tor	0.4.9.15-0+deb13u1
```

## Open Production-Gate Items

1. **Signed-archive comparison (production gate) (`poc/audit/endgame.md`):** `pending — production gate`. Before building production fronts on the anonymous Qubes/Whonix workstation, download `/EndGameV3.tar.gz` over Tor from Dread, verify `/u/Paris`'s PGP signature and SHA-256 `1ba58a3eedf49ed5a87930255c6a0e755870eda1500ddf33d17769dab8d5827f`, and diff every kept file against pinned commit `c052a294b0d6bd3169c7cafdb43a89da1582de9d`.
2. **Clearnet research exposure (Design §7.1):** On 2026-11-27, initial design research contacted GitHub (EndGame and Onionbalance repos), `packages.debian.org`, `monero.observer`, and `mallory.ai` over clearnet from this connection. Production deployment must weigh this exposure (e.g., leaving a long gap before launch or using a different connection) and re-fetch pinned sources fresh on the anonymous workstation; no throwaway PoC files, keys, or themes carry over to production.
3. **Flood-load scenarios (`s1b_break_level`, `s2_web_flood`, `s3_tor_flood`):** Skipped because `poc/flood` is not installed. Supply a load driver, run `python3 poc/scenarios/run_all.py` up to the checkpoint, review `s1_baseline.json` and `break_level.json`, then run `python3 poc/scenarios/run_all.py --past-checkpoint` and re-run `python3 poc/scenarios/summary.py` to record `s3_defenses.json` decisions.
