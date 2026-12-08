# Opus 5.5 (`xhigh`) Cycle 11 Security & Architecture Re-Audit

- **Date:** 2026-12-02
- **Audit Scope:** Opus 5.5 xhigh Cycle 11 security & architecture re-audit

**Verdict: FAIL.** Cycle 11 found 1 new Medium (C11-M1). Both Cycle 10 repro paths are now closed, but a Cycle 10 change opened a new way around the `compromised` latch.

The audit was read-only. Nothing in the repo was changed: the source and `.pyc` timestamps predate this session. The simulation scripts ran in `/tmp/c11sim` against a fake transport and have been deleted. I didn't touch `bridges.conf` or any Docker containers, and C2 was out of scope.

**Tests:** `python3 -B -m unittest discover -s tests -v` ran 30 tests and all passed. `python3 -B poc/endgame/check_audit.py` printed `PASS check_audit`.

## 1. Severity summary

| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | — |
| High | 0 | — |
| **Medium** | **1** | **C11-M1** |
| Low | 4 | C11-L1 (what's left of C10-L4), C11-L2, C11-L3, C9-L7 (carried over) |
| Info | 3 | C11-I1 … C11-I3 |

## 2. Verification matrix

| ID | Status | Evidence |
|---|---|---|
| **C10-M1** | ✅ **FIXED** (but see C11-M1) | Simulated full move from `balancer` to `balancer-b` burned `balancer` (name, `admin_onion`, `ssh_host_key`), pruned it, set boot-id baseline for `balancer-b`, and cleared latch. All re-use paths refused with no key pushed. |
| **C10-L1** | ✅ FIXED | `cmd_status` emits `compromised`; `renew_statement` falls back to `inventory.supersedes`; Tails gpgv verification matches. |
| **C10-L2** | ✅ FIXED | Boot-id baseline refreshed after planned reboot, cleared on balancer enroll/prune, and set for move target on finalization. |
| **C10-L3** | ✅ FIXED | Staged/active hash checked before `rejected_bundles`; `max(prev_local, version)` persisted. |
| **C10-L4** | ⚠️ PARTIAL (see C11-L1) | Step 2 isolates failed front, but step 4 calls strict `publish_site`. |
| **C9-L7** | ❌ OPEN | `"staged_at": float(now)` (`poc/lib/pocblog/bundle.py:584`). |

## 3. Findings

### C11-M1 (Medium): a refused `move-address --target <active balancer>` leaves the latch open for the seized balancer
- `cli.py:313-319` writes `balancer_status=compromised` and `move_target=target` before checking `old_balancer == target` (`cli.py:321-326`), leaving `state/move_target` pointing at the active (seized) balancer.
- `assert_balancer_not_latched` (`fleet.py:211-213`) exempts `move_target`, allowing `rekey-fronts` and `reboot-balancer` to talk to the seized balancer.
- **Fix:** Validate target (not active balancer, balancer role, not burned including onion/host key) BEFORE writing `balancer_status`/`move_target`; in `assert_balancer_not_latched`, only allow the `move_target` exception when `move_target != t.active_balancer()`; make `--target` required and update `docs/DEPLOYMENT.md`; add real `_cmd_move_address` tests.

### C11-L1 (Low, remainder of C10-L4): one dead front still stops `move-address`
- `publish_site` raises on any upload/staging error (`fleet.py:559-570`) during step 4 (`cli.py:403`).
- A down front never receives `set-master-address` later when it returns.
- **Fix:** Add `allow_partial` support to `publish_site` (used by `move-address` with majority/quorum check and loud warning, recording missing fronts in `move_state`), and have `register_fronts` push inventory `master_address` to any front reporting a mismatched `master_address`.

### C11-L2 (Low): commands aimed at "the balancer" don't check the target's role
- `cli.py:283` and `fleet.py:840-844` don't verify that the target node is actually a balancer (not a front), risking sending master/backup key bytes to a front.
- **Fix:** Store `role` in inventory on enroll (and infer/check existing role safely: refuse any node listed in `fronts` or with `role == "front"` or without balancer role) before latching or exporting any key.

### C11-L3 (Low): `allow_no_balancer_auth` skips the latch check but still asks the active balancer for health auth
- `fleet.py:1028-1050`: skips latch check yet still calls `gen-health-auth` on `t.active_balancer()`. `reconcile.py:477-484` sets `allow_no_balancer_auth` when balancer changes before updating `active_balancer`.
- **Fix:** Never skip the latch when contacting a balancer; pass explicit `auth_balancer` (e.g. `spec.balancer.name`) or skip `gen-health-auth` entirely when `allow_no_balancer_auth=True` / target balancer is not ready or latched, never asking the old active balancer.

### C9-L7 (Low): `staged_at` timestamp granularity
- `poc/lib/pocblog/bundle.py:584` writes `"staged_at": float(now)`. Quantize to UTC day boundary (`float(int(now // 86400) * 86400)` or `int(now // 86400) * 86400`).

### Info
- **C11-I1:** `load_burned_nodes` treats 0-byte file as empty and drops non-dict elements (`fleet.py:128-136`). Fail closed on 0-byte file (when file exists) or non-dict elements.
- **C11-I2:** `move-address` checks `assert_not_burned` by name only (`cli.py:314`); pass inventory `admin_onion` and `ssh_host_key` as well.
- **C11-I3:** Test `_cmd_move_address` end-to-end (including refused `--target == active_balancer`, role check, burned target, interrupted resume, and 1 dead front).
