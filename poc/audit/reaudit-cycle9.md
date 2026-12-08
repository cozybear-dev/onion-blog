# Opus 5.5 (`xhigh`) Security & Architecture Re-Audit — Cycle 9

**Verdict: FAIL.** There are no Critical or High findings, but two Medium findings remain. C8-C1, C8-M1, C8-M3 and C8-M4 are fixed. The C8-M2 fix doesn't work on a real front, so C8-M2 is reopened as C9-M1.

This was a read-only review. I edited nothing in the repo and never touched `bridges.conf` or any live bridge data (`poc-live/config/tor-bridges.conf` only contains an `%include`). Verification: the 29 ops unit tests pass with `python3 -B -m unittest tests.test_onionops`. pytest isn't installed, so I did not run the `poc/lib` tests. The reproductions used temporary directories only.

## Severity Summary

| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | — |
| High | 0 | — |
| **Medium** | **2** | **C9-M1** (C8-M2 reopened), **C9-M2** |
| Low | 9 | C9-L1 … C9-L9 |
| Info | 3 | C9-I1 … C9-I3 |

## Verification Matrix

| ID | Status | Evidence |
|---|---|---|
| **C8-C1** | ✅ FIXED | `validate_ssh_dest` uses strict target/user regexes, and `--` is placed before the destination in PoC and Prod `ssh`/`sftp_batch`, including the inline sftp script ([transport.py:34-46](../../ops/onionops/transport.py#L34), [:318](../../ops/onionops/transport.py#L318), [:385](../../ops/onionops/transport.py#L385), [:626](../../ops/onionops/transport.py#L626), [:655](../../ops/onionops/transport.py#L655)). `register_fronts` and `rotate_health_auth` require the returned keys to equal the requested set, plus `_SAFE_NAME_RE` and `_CLIENT_AUTH_RE` ([fleet.py:498-507](../../ops/onionops/fleet.py#L498), [:643-654](../../ops/onionops/fleet.py#L643)). `op_ssh` has the same allowlist plus `--` ([common.py:137-152](../../poc/runbooks/common.py#L137)), and so does the PoC runbook ([register_fronts.py:208-214](../../poc/runbooks/register_fronts.py#L208)). The regression test passes. Every other `ssh`/`sftp` call site uses operator-controlled names only. |
| **C8-M1** | ✅ FIXED (Low residual: C9-L5) | `resolve_master_address` reads inventory, then vault, then pins the result, and never queries fronts ([fleet.py:137-166](../../ops/onionops/fleet.py#L137)). `front_master_mismatches` gates `overall_ok` ([:199-212](../../ops/onionops/fleet.py#L199), [:275](../../ops/onionops/fleet.py#L275)). |
| **C8-M2** | ❌ **OPEN, see C9-M1** | The median-based inflation resistance works ([fleet.py:303-331](../../ops/onionops/fleet.py#L303)). Staging verification can never succeed on a real front, so `last_published_version` is never written. |
| **C8-M3** | ✅ FIXED | sign.py pins `--faked-system-time` to the SDE or UTC midnight, and never earlier than key creation. This covers `ensure_key`, `sign_posts`, `sign_manifest`, `bundle_and_sign` and the CLI paths ([sign.py:60-85](../../poc/operator/sign/sign.py#L60), [:96-101](../../poc/operator/sign/sign.py#L96), [:130](../../poc/operator/sign/sign.py#L130), [:170](../../poc/operator/sign/sign.py#L170), [:216](../../poc/operator/sign/sign.py#L216)). vault.py does the same for keygen, `certify-content` and `sign-statement`, and day-quantizes `issued`/`valid_until` ([vault.py:112-118](../../poc/operator/vault/vault.py#L112), [:311](../../poc/operator/vault/vault.py#L311), [:433-448](../../poc/operator/vault/vault.py#L433)). |
| **C8-M4** | ✅ FIXED (test is vacuous: C9-L3) | `exec env PYTHONPATH=/opt/pocblog … sign-statement --derive` ([qubes.py:93-98](../../ops/onionops/qubes.py#L93)). All 8 vault and 3 sign handlers set PYTHONPATH (`SignBundle` does it through an `env` dict at [:184](../../ops/onionops/qubes.py#L184)). |
| C8-L1 | ✅ FIXED (residual: C9-L8) | The allowlist and test are present ([leakcheck.py:31-34](../../poc/lib/pocblog/leakcheck.py#L31), [:440-449](../../poc/lib/pocblog/leakcheck.py#L440), [test_leakcheck.py:369](../../poc/lib/tests/test_leakcheck.py#L369)). |
| C8-L2 | ✅ FIXED (residual: C9-L4) | `_safe_term` is applied to all human status output ([cli.py:75-126](../../ops/onionops/cli.py#L75)). |
| C8-L3 | ✅ FIXED | `enroll_machine` now refuses to run without `out_dir` or `bootstrap_ssh` ([fleet.py:750-755](../../ops/onionops/fleet.py#L750)). |
| C8-L4 | ⚠️ PARTIAL | `renew-statement` and the 14-day warning exist ([fleet.py:1095-1100](../../ops/onionops/fleet.py#L1095), [:1184-1200](../../ops/onionops/fleet.py#L1184)). The supersedes field is wrong after a move (C9-L2), and the publish step always fails (C9-M1). |
| C8-L5 | ✅ FIXED | Duplicate health onions are isolated in both functions ([fleet.py:476-489](../../ops/onionops/fleet.py#L476), [:615-632](../../ops/onionops/fleet.py#L615)). The PoC runbook lacks it (C9-I2). |
| C8-L6 | ✅ FIXED | `--max-filesize 65536` plus a length re-check ([guard.py:159-176](../../poc/balancer/guard.py#L159)). |
| C8-I2 | ✅ FIXED | `install.sh` fails closed on an empty `ADMIN_ONION`, `SSH_HOST_KEY` or front `HEALTH_ONION` ([bootstrap.py:1473-1481](../../ops/onionops/bootstrap.py#L1473)). |
| C8-I3 | ✅ FIXED | The captcha binary is checked before the host is modified ([bootstrap.py:1221-1234](../../ops/onionops/bootstrap.py#L1221)). |

## Medium Findings

### C9-M1: publish staging verification can never succeed (C8-M2 reopened)
- **Where:**
  - [health.py:68-80](../../poc/front/health.py#L68) counts only **directories** named `N` or `release-N` under `site/staged/`.
  - [bundle.py:583-587](../../poc/lib/pocblog/bundle.py#L583) writes staged markers as **files** named `staged/<N>.json`, and extracts content to `releases/<N>`.
  - The consumer is [fleet.py:410-439](../../ops/onionops/fleet.py#L410).
- **Reproduced:** with the exact `process_inbox` layout (`version=2`, `releases/3/`, `staged/3.json`), `build_status_payload` returns `staged_versions: []`.
- **Mechanism:**
  - On every real front `staged_versions` is always empty, and `bundle_version` only advances at the slot boundary (24 h in prod).
  - So `publish_site` raises after 45 s and never writes `state/last_published_version`.
  - The next publish reuses N. Fronts that already staged N reject it ("already staged"), which is exactly the silent drop C8-M2 was meant to fix.
- **Impact:**
  - Every `blogctl publish` and `renew-statement` fails.
  - `blogctl up` fails at step 4 about 85–90% of the time on a fresh PoC/live cluster ([cli.py:151-155](../../ops/onionops/cli.py#L151), [:194-198](../../ops/onionops/cli.py#L194)).
  - **`move-address` can never finalize** in prod ([cli.py:374-379](../../ops/onionops/cli.py#L374)). The latch stays `compromised` and inventory keeps the seized balancer and the old master address. Status and `watch` then monitor the **old (seized) address**, and the daily M-5 `rekey-fronts` timer is refused indefinitely.
  - The unit test hides all of this because its fake transport fabricates `staged_versions` ([test_onionops.py:1087-1093](../../ops/tests/test_onionops.py#L1087)). The scenario suite uses the legacy `poc/runbooks/publish.py` and never runs `publish_site`.
- **Fix:**
  1. **Do not report staging in `health.py`.** That endpoint is what the health onion serves to the balancer ([torrc-admin.tmpl:17-18](../../poc/front/torrc-admin.tmpl#L17)), so staged versions there would leak operator upload times to a seizable balancer. Compute it instead in the admin-only [ops_helper.py `_cmd_status`](../../poc/front/ops_helper.py#L166): use `lstat` regular files matching `^\d+\.json$` under `site/staged/`, cross-checked against `releases/<N>/`.
  2. Report a content hash per staged version (sha256 of `releases/N/MANIFEST.json`) and the reason from `rejected/bundle-N.tar.reason`. `publish_site` should then match the hash of the bundle it uploaded, not just the version number, and fail fast on a rejection.
  3. Persist the version reservation **right after signing succeeds and before upload**, so a failed or partial publish never reuses N.
  4. Add a test against the real `process_inbox` layout and an end-to-end `publish_site` test.

### C9-M2: in prod mode, admin subprocesses cannot import `pocblog`
- **Where:**
  - [transport.py:669-689](../../ops/onionops/transport.py#L669): `ProdTransport.admin_python` runs `python3 -c` with `os.environ` and never sets PYTHONPATH.
  - `fleet.py` adds `poc/lib` to its own `sys.path` only ([fleet.py:34-36](../../ops/onionops/fleet.py#L34)); subprocesses don't inherit it.
  - The admin scripts import `pocblog.descriptors` ([fleet.py:50](../../ops/onionops/fleet.py#L50)) and `pocblog.clientauth` ([fleet.py:761](../../ops/onionops/fleet.py#L761)).
- **Reproduced:** with PYTHONPATH unset, `ProdTransport.admin_python(...)` fails with `ModuleNotFoundError: No module named 'pocblog'`.
- **Impact:**
  - Prod `enroll`, `replace-front` and `apply` fail.
  - `status` always reports the master descriptor as FAIL.
  - `watch` calls `fetch_master_descriptor` without a try ([fleet.py:1392](../../ops/onionops/fleet.py#L1392), [:1444](../../ops/onionops/fleet.py#L1444)), so the generated `onionblog-watch.service` ([qubes.py:264-279](../../ops/onionops/qubes.py#L264)) **crash-loops and silently disables the H9 balancer watchdog**. This persists even if the operator exports PYTHONPATH in their shell, because systemd user units don't inherit it.
  - This is the same class of bug as C8-M4.
- **Fix:** in `ProdTransport.admin_python`, prepend `str(POC_DIR / "lib")` to `env["PYTHONPATH"]`. Document the `stem` dependency on `blog-admin`. Add a test that runs `admin_python("import pocblog.descriptors, pocblog.clientauth")` with PYTHONPATH unset.

## Low Findings

- **C9-L1: the watchdog is fragile and its alerts are easy to miss.**
  - Any `CalledProcessError`, `TimeoutExpired` or `JSONDecodeError` from `fetch_master_descriptor` crashes `watch` ([fleet.py:1392](../../ops/onionops/fleet.py#L1392), [:1444](../../ops/onionops/fleet.py#L1444)). A stem parse error on a crafted descriptor from the master-key holder would do it, because `intro_auth_keys` is not wrapped in try.
  - `Restart=on-failure` restarts the unit even after a LOSS exit (3), and the restart re-baselines `initial_boot_id` ([fleet.py:1410](../../ops/onionops/fleet.py#L1410)). The unit has no `--notify-cmd`, so alerts only reach the journal.
  - **Fix:** treat fetch exceptions as a failed fetch, persist the boot_id baseline under `state/`, and add `RestartPreventExitStatus=3` plus a notify command to the generated unit.
- **C9-L2: `renew_statement` hardcodes `supersedes "none"`** ([fleet.py:1191](../../ops/onionops/fleet.py#L1191)).
  - In Tails mode, after any address move, the gpgv-verified `--derive` statement contains `supersedes=<old>`, so the comparison at [transport.py:846-851](../../ops/onionops/transport.py#L846) refuses it.
  - In PoC/live it silently drops the supersedes chain.
  - **Fix:** pass `inventory["supersedes"]` or the vault-derived value.
- **C9-L3: the regression tests prove less than they claim.**
  - The C8-M4 test globs `out/"vault"` and `out/"sign"`, but the kit writes `blog-vault/` and `blog-sign/`. It matches 0 files and asserts nothing ([test_onionops.py:1125](../../ops/tests/test_onionops.py#L1125)); I reproduced this.
  - The C8-M2 test fabricates the staged state (see C9-M1).
- **C9-L4: `_safe_term` leaves some control characters** ([cli.py:75-81](../../ops/onionops/cli.py#L75)).
  - It doesn't strip C1 controls (U+0080–U+009F, e.g. U+009B CSI, which `json.loads` produces from `\u009b`) or bidi/format characters.
  - sftp stderr from a front ends up unsanitized in exception text ([transport.py:400](../../ops/onionops/transport.py#L400), [:665](../../ops/onionops/transport.py#L665)).
  - **Fix:** drop characters whose `unicodedata.category` is `Cc` or `Cf`.
- **C9-L5: master-address pinning has two weaknesses.**
  - In Tails mode, `vault_status()` reads an unauthenticated `vault_status.json` from the transfer USB ([transport.py:749-750](../../ops/onionops/transport.py#L749)), and `resolve_master_address` pins it into inventory permanently ([fleet.py:156-165](../../ops/onionops/fleet.py#L156)).
  - If inventory is corrupt or not a dict, it is overwritten with only `{master_address}`, losing the node entries.
  - **Fix:** derive the address from the pinned, gpgv-verified statement, and refuse to overwrite an unparseable inventory.
- **C9-L6: `publish_site` aborts at the first unreachable front** ([fleet.py:405-408](../../ops/onionops/fleet.py#L405)). There is no try/except, so one seized or down front stops the remaining fronts from receiving the bundle, including during a move. **Fix:** upload to every front, collect errors, and report a partial result.
- **C9-L7: fronts record upload time to the second.** The front stores `staged_at` to the second on persistent `/var/lib/poc/site/staged/N.json`, and also logs it ([bundle.py:583-587](../../poc/lib/pocblog/bundle.py#L583), [activate.py:38](../../poc/front/activate.py#L38)). A seized front reveals operator upload times, the same class of leak as C8-M3. **Fix:** store only the slot index, which is all `activate_due` needs.
- **C9-L8: the media allowlist still lets some metadata through.** It allows `.ico`, but `.ico` is neither stripped by `mat2` nor metadata-checked ([leakcheck.py:31-34](../../poc/lib/pocblog/leakcheck.py#L31), [publish.py:20](../../poc/operator/build/publish.py#L20)). The magic-based check also skips GIF (comment/XMP extensions). **Fix:** remove `.ico` or strip it, and check GIF extensions.
- **C9-L9: `apply` can fail after it has already pruned nodes.**
  - `reconcile._parse_node` accepts names like `1x` or `front_1` ([reconcile.py:156](../../ops/onionops/reconcile.py#L156)) that `enroll_machine` and `validate_ssh_dest` reject.
  - `apply` without `--out` raises the C8-L3 error only after pruning ([reconcile.py:429-454](../../ops/onionops/reconcile.py#L429)).
  - **Fix:** validate names with `_SAFE_NAME_RE` and check the `out_dir` requirement before taking any action.

## Info Findings

- **C9-I1: documentation gaps.**
  - There are no install steps for `blogctl`, `pocblog` or `stem` on `blog-admin`.
  - The manual `vault.py`/`sign.py` commands in `docs/DEPLOYMENT.md` lack PYTHONPATH.
  - `ops/README.md` doesn't list `renew-statement`.
  - C8-I5 is still open: the docs say 2 intro points per front.
- **C9-I2: the PoC `register_fronts.py` lacks C8-L5 isolation.** One bad front aborts registration for all fronts.
- **C9-I3: `enroll --bootstrap-ssh` passes its destination to ssh without `--`** ([fleet.py:985-992](../../ops/onionops/fleet.py#L985)). The value is operator-supplied, so this is consistency hardening only. Separately, `current_max_bundle_version` uses the upper median ([fleet.py:330](../../ops/onionops/fleet.py#L330)), so 2 of 4 compromised fronts can inflate the version and make publishes fail.

I found no new issues in `cloudinit.py`, `tor_close_proxy.py`, `activate.py`, the endgame nginx `site.conf` server block, or the front/balancer forced-command helpers. C8-I1, C8-I4 and C8-I6 (image rebuild and live re-verification) remain pending, and C2 was out of scope.

**Priority:** fix C9-M1 (including the constraint not to expose staging through `health.py`) and C9-M2, fix the vacuous tests (C9-L3), then re-run `blogctl up`, `publish` and `move-address` end-to-end on `poc-live`.
