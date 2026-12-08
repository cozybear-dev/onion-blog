# Opus 5.5 (`xhigh`) Security & Architecture Re-Audit — Cycle 8

**Verdict: FAIL.** All Cycle 7 fixes (`C7-H1`, `C7-M1`, `C7-L1`, `C7-I2`, `C7-I3`) plus `C6-M1` and `C6-L1` end-to-end were verified **FIXED**. A fresh adversarial sweep of the operator CLI, transport, signing, and vault compartments found **1 Critical (`C8-C1`), 0 High, 4 Medium (`C8-M1`–`C8-M4`), 6 Low (`C8-L1`–`C8-L6`), and 6 Info (`C8-I1`–`C8-I6`)**.

## Critical

- **C8-C1:** Compromised balancer achieves RCE on `blog-admin` via SSH option injection (`-oProxyCommand=...`) because `register_fronts` (`ops/onionops/fleet.py:538-549`, `poc/runbooks/register_fronts.py:208-209`) iterates unvalidated keys from balancer's `gen-health-auth` JSON and passes them to `ssh` without `--` or target-name allowlist validation (`ops/onionops/transport.py:298-304`, `:609-611`).

## Medium

- **C8-M1:** `resolve_master_address` (`ops/onionops/fleet.py:150-158`, `:200-201`) trusts the first front's `get-master-address` ahead of the vault/inventory.
- **C8-M2:** `publish` (`ops/onionops/fleet.py:296-307`, `:335-337`) computes next version from fronts' *active* `bundle_version` (vulnerable to same-slot silent drop and compromised-front version inflation past `_MAX_VERSION_JUMP`) and reports success without verifying staging.
- **C8-M3:** OpenPGP signature timestamps in `poc/operator/sign/sign.py:104-121,146-161` and `poc/operator/vault/vault.py:398-399` leak operator working-hours wall-clock timestamps to the second instead of quantizing to the UTC slot (`--faked-system-time "<SDE>!"` and day-quantized `issued`/`valid-until`).
- **C8-M4:** Qubes `onionblog.VaultSignStatement` handler (`ops/onionops/qubes.py:93-102`) omits `env PYTHONPATH=/opt/pocblog`, crashing `move-address` in Qubes.

## Low

- **C8-L1:** Media metadata check only covers 5 extensions (`publish.py:19`, `leakcheck.py:407-414`); allowlist safe static asset types and refuse unknown media formats.
- **C8-L2:** `cli.py:96-112` prints untrusted remote strings without stripping terminal escape sequences.
- **C8-L3:** `enroll` / `apply` without `--out` regenerates node keys but discards the lockdown/apply-public script.
- **C8-L4:** Address statement expires after 90 days with no `renew-statement` command or expiry warning.
- **C8-L5:** A compromised front reporting another front's health onion causes `gen-health-auth` to fail for the whole fleet instead of skipping conflicting fronts and alerting.
- **C8-L6:** Guard's health fetch (`poc/balancer/guard.py:155-170`) lacks `--max-filesize 65536`.

## Info

- **C8-I1:** Rebuild Docker images and re-run PoC / `poc-live` verification once PASS is reached.
- **C8-I2:** `install.sh` should exit non-zero if `ADMIN_ONION` (or `HEALTH_ONION` on front) is empty.
- **C8-I3:** Check `/usr/local/bin/endgame-captcha` availability earlier in `install.sh`.
- **C8-I4:** Confirm `selfcheck` / `guard` `HSFETCH` behaviour on `poc-live` during live verification.
- **C8-I5:** Align `README.md` intro-point count (3 per front).
- **C8-I6:** `0o1775` in non-front/non-balancer PoC helper containers.
