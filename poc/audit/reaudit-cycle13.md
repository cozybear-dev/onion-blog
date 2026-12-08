# Opus 5.5 (`xhigh`) Cycle 13 Security & Architecture Re-Audit

- **Date:** 2026-12-02
- **Audit Scope:** Opus 5.5 xhigh Cycle 13 security & architecture re-audit

**Verdict: PASS.** 0 Critical, 0 High, 0 Medium, 1 Low, 5 Info. All Cycle 12 fixes hold as written. One new Low finding (`C13-L1`): a gap next to the C12-M1 fix, reachable only if the operator skips the documented runbook.

All tests pass:
- `python3 -B -m unittest discover -s ops/tests -v`: 32/32 OK, including `test_c12_m1_l1_l2_l3_apply_burn_aliasing_latch_and_resume`.
- `python3 -B poc/endgame/check_audit.py`: PASS.
- `poc/lib/tests/test_bundle.py`: 14/14.

## Severity summary
| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | — |
| High | 0 | — |
| Medium | 0 | — |
| Low | 1 | C13-L1 |
| Info | 5 | C13-I1 … C13-I5 |

## Verification matrix
| ID | Status | Evidence |
|---|---|---|
| C12-M1 (move-address) | ✅ FIXED | Old balancer name, onion, and host key snapshotted before latch; final burn uses snapshot. |
| C12-M1 (apply) | ✅ FIXED | Refuses when latched or `move_state.json` exists (no `move_target` exception); `--allow-balancer-switch` refuses identity reuse and burns old balancer before prune. |
| C12-M1 (enroll) | ✅ FIXED | Protects active/old balancer name, onion, and host key while latched or moving. |
| C12-M1 (docs) | ✅ FIXED | `docs/DEPLOYMENT.md:189` updated to latch → enroll → apply-public → move-address `--target` → export-spec. |
| C12-L1 | ✅ FIXED | Duplicate onion/host-key/health-onion checks run before `admin_python`, in `FleetSpec`, and in `move-address`. |
| C12-L2 | ✅ FIXED | Latch check runs before `admin_python` for fronts. |
| C12-L3 | ✅ FIXED | `latch_compromised` and `blogctl latch` implemented and documented. |
| C12-I1 | ✅ FIXED | `reboot_balancer` uses `require_enrolled=(t.mode_name not in {"poc", "live"})`. |
| C12-I2 | ✅ FIXED | Shared `front_quorum` enforced before vault promote and in `publish_site`. |
| C12-I4 | ✅ FIXED | `fleet.py:1910` and `ARCHITECTURE.md:253` include `--target <new-balancer>`. |
| C12-I5 | ⚠️ PARTIAL (see C13-I1) | `mtime`/`atime` quantized to slot boundary on `staged/<v>.json` and `releases/<v>`. |
| C12-I6 | ✅ FIXED (see C13-I4) | Interrupted-resume test and mtime test both pass. |

## Residual Low / Info Notes
- **C13-L1 (Low):** Replacing active balancer under the same name while unlatched (`apply` replace or `enroll --name <active>`) is not treated as a balancer switch (requires two departures from the documented runbook).
- **C13-I1 (Info):** `os.utime` updates `ctime` to current wall clock and does not touch parent dirs (`staged/`, `releases/`).
- **C13-I2 (Info):** `apply --allow-balancer-switch` burns old balancer before subsequent steps that can fail.
- **C13-I3 (Info):** `blogctl latch` has no `--confirmed` flag (fails safe).
- **C13-I4 (Info):** Resume test doesn't assert state cleanup after resume (confirmed by probe on uninterrupted path).
- **C13-I5 (Info):** Target reboot during an in-progress move before promote would load old master key until re-pushed.
