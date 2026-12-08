# Opus 5.5 (`xhigh`) Security & Architecture Re-Audit — Cycle 10

**Verdict: FAIL.** There are **0 Critical, 0 High, 1 Medium (`C10-M1`), 5 Low (`C10-L1`–`C10-L4`, `C9-L7`), and 4 Info (`C10-I1`–`C10-I4`)**. All Cycle 9 Mediums (`C9-M1`, `C9-M2`) and Lows (`C9-L1`, `C9-L3`–`C9-L6`, `C9-L8`, `C9-L9`, `C9-I3`) were verified **FIXED**.

## Medium

- **C10-M1:** After a completed `move-address`, the old (seized) balancer remains enrolled in `blog-admin` (`inventory.json`, SSH keys, `ssh/config`, `known_hosts`) and the latch is cleared, so `reboot-balancer --target balancer` pushes the NEW live master key to the seized host and `apply` with a stale `fleet.json` prunes `balancer-b` and re-registers fronts onto the seized host.
  - **Fix:** Record `old_balancer` in `move_state`; on finalization record it in `state/burned_nodes.json` (name, `admin_onion`, `ssh_host_key`) and prune it from `blog-admin`; add `assert_not_burned` across all balancer/enroll/apply operations; refuse switching/pruning `active_balancer` in `apply_fleet` without an explicit flag.

## Low

- **C10-L1:** `vault.py status` never emits `"compromised"`, so `renew_statement` always passes `"none"`. Fix: add `"compromised": _load_compromised_addrs()` to `vault.py cmd_status` and fallback to `inventory["supersedes"]`.
- **C10-L2:** `reboot_balancer` and balancer enroll/prune don't refresh/clear `state/balancer_boot_id_<bal>`, causing `watch` to false-LOSS on restart after planned reboot/replacement.
- **C10-L3:** `publish_site` checks `rejected_bundles` before matching staged/active hash, and overwrites `last_published_version` without `max(existing, version)`.
- **C10-L4:** `move-address` step 2 `set-master-address` loop has no per-front error isolation.
- **C9-L7:** `staged_at` still recorded to the second in `staged/<N>.json`.
