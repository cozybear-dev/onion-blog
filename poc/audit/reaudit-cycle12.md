# Opus 5.5 (`xhigh`) Cycle 12 Security & Architecture Re-Audit

- **Date:** 2026-12-02
- **Audit Scope:** Opus 5.5 xhigh Cycle 12 security & architecture re-audit

## Cycle 12 re-audit: Verdict FAIL (0 Critical, 0 High, 1 Medium, 3 Low, 6 Info)

All Cycle 11 fixes hold as written. Cycle 12 found one Medium (`C12-M1`), 3 Low (`C12-L1`–`C12-L3`), and 6 Info (`C12-I1`–`C12-I6`).

### Severity summary
| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | — |
| High | 0 | — |
| **Medium** | **1** | **C12-M1** |
| Low | 3 | C12-L1, C12-L2, C12-L3 |
| Info | 6 | C12-I1 … C12-I6 |

### Verification matrix
| ID | Status | Evidence |
|---|---|---|
| C11-M1 | ✅ FIXED | All target checks run before latch is written; `--target` required; `move_target != active_bal` enforced. |
| C11-L1 | ✅ FIXED | Partial publish quorum + `register_fronts` master_address healing & reboot verified. |
| C11-L2 | ✅ FIXED (see C12-I1) | Role stored at enroll; `assert_is_balancer` rejects fronts. |
| C11-L3 | ✅ FIXED (see C12-L2) | `allow_no_balancer_auth=True` never contacts balancer; latch always checked otherwise. |
| C9-L7 | ✅ FIXED (see C12-I5) | `staged_at` and staged log quantized to slot boundary. |
| C11-I1 | ✅ FIXED | Empty / non-object `burned_nodes.json` raises. |
| C11-I2 | ✅ FIXED | Burned check uses name, admin onion, and host key. |
| C11-I3 | ⚠️ PARTIAL (see C12-I6) | End-to-end and quantization tests added; interrupted-resume test still missing. |

### Findings
- **C12-M1 (Medium):** Balancer switch via `apply` skips `move-address` and the burn:
  1. `docs/DEPLOYMENT.md:189` said "enroll in `fleet.json`" (implies `apply`); `apply --allow-balancer-switch` prunes the seized balancer without burning it and updates `active_balancer`, blocking `move-address`.
  2. `apply` allowed `move_target` through while latched, pruning the old balancer before `move-address` finalized so the burn had empty onion/host key.
  3. Re-enrolling the seized balancer's name during a move replaced its inventory identity before final burn.
  4. Root cause: old balancer's identity was read from mutable inventory at finalization instead of snapshotted at latch time.
  - **Fix:** Snapshot `old_balancer` name, `admin_onion`, and `ssh_host_key` in `move_state` at latch time and burn from that snapshot; refuse `apply` whenever latched OR `move_state.json` exists (no `move_target` exception); burn old active balancer whenever `apply --allow-balancer-switch` prunes/replaces it; block `enroll` on active balancer's name/identity while latched or moving; update `docs/DEPLOYMENT.md:189` to `blogctl enroll` → `move-address` → `export-spec`.
- **C12-L1 (Low):** Identity aliasing: `enroll` and `FleetSpec` accept duplicate `admin_onion` or `ssh_host_key` across different node names, allowing `move-address` to push `backup.key` to the seized host under a new alias. Fix: reject duplicate `admin_onion`/`ssh_host_key` (and `health_onion`) across other enrolled nodes at `enroll` and in `FleetSpec`, and refuse `move-address` if target's `admin_onion` or `ssh_host_key` matches `old_balancer`!
- **C12-L2 (Low):** `enroll_machine` mutates keys/inventory/known_hosts (`admin_python`) BEFORE checking `assert_balancer_not_latched`, leaving state mutated without writing `apply-public-*.sh` if latched. Fix: check `assert_balancer_not_latched` BEFORE calling `admin_python`.
- **C12-L3 (Low):** No way to latch manually in default alert-only watch mode before the replacement balancer is enrolled. Fix: add `blogctl latch` subcommand (`--confirmed` or direct, setting `state/balancer_status=compromised` and clearing `state/planned_reboot` & `state/move_target` if no active `move_state.json`).
- **C12-I1:** `require_enrolled=(t.mode_name == "prod")` never matches real prod mode names (`"qubes"`, `"tails"`). Fix: `t.mode_name not in {"poc", "live"}`.
- **C12-I2:** `move-address` step 2 proceeded with 1 front even when quorum (majority) wasn't met, hitting vault promote before step 4 failed quorum. Fix: enforce the same quorum helper in step 2 BEFORE vault promote!
- **C12-I4:** Update `fleet.py:1805` and `docs/ARCHITECTURE.md:253` to include `--target <new-balancer>`.
- **C12-I5:** `os.utime` on `staged/<v>.json` and `releases/<v>` (and extracted files) to the quantized `staged_at` slot timestamp in `bundle.py`!
- **C12-I6:** Add an explicit interrupted-resume test for `_cmd_move_address` (kill after `promoted`, resume, verify single promote, single burn from snapshot, clean finalization).
