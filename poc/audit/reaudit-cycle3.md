# Cycle 3 re-audit: Tor v3 Onion Blog

**Verdict: FAIL.** There is 1 High and 3 Medium, and no Criticals. C2 is excluded as instructed.

All 19 Cycle-2 findings were addressed: 18 are fixed and M-6 is partial. But three of the fixes introduced the new problems:
- **High:** the M-6 policy-sync fix now re-keys every front without re-registering them. Changing policy through `apply` takes the whole site down.
- **Medium:** the M-1 fix leaves the captcha cookie dict unable to reclaim expired entries, so it can be filled cheaply. Once full, it refuses every captcha solve for hours.
- **Medium:** the L-2 bandguards change still closes the affected circuits about a second later, which undoes the N11 workaround.

The third Medium is new: the selfcheck "mismatch" is the one drop with no minimum-fronts floor, and it can be falsely reported.

**How I ran this:**
- Read-only. No repo files changed, which I confirmed afterwards with `find -newer` and `git status`. Nothing was staged or committed, no containers were touched, and `bridges.conf` was not read.
- I ran four stdlib simulations from `/tmp/audit3` (`python3 -I`, `PYTHONDONTWRITEBYTECODE=1`):
  - all 17 `test_introcheck.py` tests through a stub runner (17/17 pass);
  - extra `DropDecider` scenarios;
  - a compile check of the guard's systemd patch;
  - the patched bandguards `check_circuit_limits`.
- pytest isn't installed, so no other test suites were run.

## 1. Cycle-2 finding verification

| ID | Prior Severity | Status | Evidence |
|---|---|---|---|
| H-1 | High | **FIXED** | Floor now covers every drop except self-reported mismatch ([guard.py:446-458](../../poc/balancer/guard.py#L446)). A fork drop needs never-seen intro points on 2 consecutive lower-revision fetches. A stale copy of an already-seen set is skipped ([introcheck.py:273-282](../../poc/lib/pocblog/introcheck.py#L273)). A Tor restart advances the baseline and alerts, with or without a reachable `/status` (`:307-333`). Stale `checked_at` is treated as unreachable (`guard.py:413-420`). A corrupt `dropped.json` aborts the cycle (`:336-341`). State persists in `guard_state.json` (`:52-77`, `:474-478`). Residuals: M-B, L-A. |
| M-1 | Medium | **FIXED** (new issue: M-A) | Bans are inserted only for AES-GCM-authenticated cookies ([site.conf:158-174](../../poc/front/nginx/endgame/site.conf#L158), `:435-439`, `:462-466`; `cap.lua:87-93`). TTL is the cookie's remaining validity (`site.conf:115-149`). Consumption uses `safe_add` (`:177-200`), and `/kill` has `limit_req` (`:456-457`). I checked that the helper's key and IV derivation matches `EVP_BytesToKey` in resty.aes. |
| M-2 | Medium | **FIXED** | Body limit and buffer are 2k ([nginx.conf:27-28](../../poc/front/nginx/endgame/nginx.conf#L27)). Circuit binding and Content-Length are checked before `read_body` ([cap.lua:295-308](../../poc/front/nginx/endgame/lua/cap.lua#L295)). Selfcheck's write error is caught (`selfcheck.py:330-333`). The guard ignores stale `/status`. Compose tmpfs is 256m in both stacks. Residual: L-E. |
| M-3 | Medium | **FIXED** | One shared latch check allows only the recorded `move_target` ([fleet.py:119-134](../../ops/onionops/fleet.py#L119)). It is called in rotate-health-auth, register, reboot, enroll, rekey and upgrade (`:402`, `:445`, `:548`, `:746`, `:1044`, `:1065`) and in apply (`reconcile.py:380`). The move target is recorded before anything is changed (`cli.py:296-298`). |
| M-4 | Medium | **FIXED** | blog-sign pulls the tar directly from blog-build ([qubes.py:38](../../ops/onionops/qubes.py#L38), `:131-143`; `transport.py:850-859`). The in-qube confirmation shows file count and a diff, and refuses if no display is available (`qubes.py:176-186`). The `BuildWriteFile` path is now the qrexec argument, `ask`, and accepts a single allowed token (`:42-43`, `:226-250`). |
| M-5 | Medium | **FIXED** (mitigated) | A daily staggered `rekey-fronts` timer bounds a clone's life to ≤24 h ([qubes.py:286-307](../../ops/onionops/qubes.py#L286); `fleet.py:1036-1054`). s5 Part C checks that the re-key evicts the rogue (`s5_stolen_key.py:355-363`). The limit is documented (`DEPLOYMENT.md:170`). |
| M-6 | Medium | **PARTIAL (regressed)** | Correct path, merge, error surfacing and `policy` in `status` are done ([front/ops_helper.py:113-127](../../poc/front/ops_helper.py#L113), `:190-243`; `reconcile.py:433-443`). But the restart re-runs `onion-prepare`, which re-keys the front, and nothing re-registers it → **H-A**. |
| L-1 | Low | **FIXED** | Bounded pool, `accept()` back-off, SAFECOOKIE with the server hash verified, one persistent control connection ([tor_close_proxy.py:32](../../poc/front/tor_close_proxy.py#L32), `:69-132`, `:181-195`). |
| L-2 | Low | **FIXED as scoped, over-corrected** | One-time exemption, ≤4 KB, logged at NOTICE ([patch_bandguards.py:30-41](../../poc/front/patch_bandguards.py#L30)). The circuit is still closed one event later → **M-C**. |
| L-3 | Low | **FIXED** | A phase file makes the move resumable and promote runs once ([cli.py:275-361](../../ops/onionops/cli.py#L275)). The Tails statement is checked with `gpgv` plus a field match (`transport.py:794-826`). Residuals: L-F and one Info. |
| L-4 | Low | **FIXED** | Default pool stripped, NTS only ([bootstrap.py:1026-1034](../../ops/onionops/bootstrap.py#L1026)); DNS allowed for chrony and the resolver (`:67-72`). Side effect: L-C. |
| L-5 | Low | **FIXED** | `O_NOFOLLOW` + `fstat` regular-file check + `ftruncate` on the descriptor ([endgame_helper.py:119-140](../../poc/front/endgame_helper.py#L119)). |
| L-6 | Low | **FIXED** | Duplicate name, instance or health onion is rejected in `update-fronts` and `gen-health-auth` ([balancer/ops_helper.py:160-185](../../poc/balancer/ops_helper.py#L160), `:286-296`). |
| L-7 | Low | **FIXED** | A parse error aborts `update-fronts`, `ensure-config` and the guard (`ops_helper.py:53-60`, `:187-192`, `:229-233`; `guard.py:336-341`). |
| L-8 | Low | **FIXED** | Consumption is an atomic `safe_add`; a concurrent replay gets `exists` and is killed (`site.conf:195`; `cap.lua:340-347`). |
| L-9 | Low | **FIXED** (static review only) | The onion-grater profile is keyed on IP, allows `GETINFO version`, and uses a dedicated gateway ([qubes.py:310-338](../../ops/onionops/qubes.py#L310); `DEPLOYMENT.md:43-44`). `replace-front` passes `--bootstrap-host-key` (`cli.py:690-698`). Not tested on real Qubes-Whonix. |
| L-10 | Low | **FIXED** | TCP, UDP, DNS and IPv6 egress probes run on front1, balancer and reader ([verify_live.py:58-119](../../poc-live/verify_live.py#L58)). Vanguards and the bandguards patch are checked (`:122-137`). The move refuses an unenrolled target before setting the latch (`cli.py:262-273`). |
| L-11 | Low | **FIXED** | Warns above 16 KB and 64 KB ([cloudinit.py:99-117](../../ops/onionops/cloudinit.py#L99)). |
| L-12 | Low | **FIXED** | All six items corrected (`ARCHITECTURE.md:234-236`, compose 256m, `DEPLOYMENT.md:43` and `:166`, `ops/README.md:33`, `bootstrap.py:11-13`). New gap: the re-key side effect in H-A is not documented. |

## 2. Detailed findings

### Critical
None. C2 is excluded per your instruction.

### High

**H-A. A policy change through `apply` re-keys every front and never re-registers them, so the whole site goes down**

- **Where:**
  - `set-policy` always adds `ENDGAME_FILTER=on` ([front/ops_helper.py:207](../../poc/front/ops_helper.py#L207)). The kit's `front.env` doesn't contain that key ([bootstrap.py:121-127](../../ops/onionops/bootstrap.py#L121)). So the first `apply` on any stock front counts as a change, and so does every real toggle.
  - On a change it runs `systemctl restart onion-prepare onion-tor-public` (`ops_helper.py:214-222`). The comment at `:215` says the instance key is preserved. It isn't: `prepare.py` deletes `/run/onion/instance` and `/run/onion/health-onion` and regenerates the EndGame secrets (`bootstrap.py:356`, `:360`, `:306`, `:456`).
  - Every front unit has `Requires=onion-prepare.service` (`bootstrap.py:574-713`), so the restart propagates to `onion-tor-admin` and `onion-sshd`. With `UsePAM no` ([sshd_config:13](../../poc/front/sshd_config#L13)), the SSH session running the helper is in sshd's cgroup and gets killed before it prints its result.
  - `apply` re-registers only when it sees drift in front *names* ([reconcile.py:269-288](../../ops/onionops/reconcile.py#L269), `:456-459`).
- **Scenario:**
  - Under attack, the operator sets `pow_queue: true` and runs `apply`, which is exactly the M-6 use case.
  - Every front comes back with new instance and health onions. The balancer keeps publishing the old instances, whose intro points died with the old Tor process. The result is a full outage.
  - `apply` reports "set-policy failed" for each front. A retry sees no change and returns `ok`. The old health onions are unreachable, so the guard just logs KEEP. Nothing alerts.
  - On a fresh deployment, the `apply` in DEPLOYMENT.md step 5 hits the same path. It only converges because the balancer still needs its first registration, plus retries.
- **Fix:**
  - Separate torrc rendering from key wiping (for example `prepare.py --render-only`), then reload or restart only `onion-tor-public`.
  - Never restart `onion-prepare` at runtime.
  - Add `ENDGAME_FILTER` to the default `front.env`.
  - Have `apply` call `register_fronts` after any front Tor restart.
  - Make `diff_fleet` compare the live instance and health hostnames against the balancer's `fronts.json`.
  - Consider `Wants=` + `After=` instead of `Requires=` for `onion-sshd` and `onion-tor-admin`, so the admin path survives.

### Medium

**M-A. A cheap fill of the cookie dict blocks all new captcha solves for up to 12 h (side effect of the M-1 fix)**

- **Where:**
  - A solve is refused with 503 when `free_space() < 256 KB` or when `safe_add` fails ([site.conf:177-199](../../poc/front/nginx/endgame/site.conf#L177); `cap.lua:340-347`).
  - All writes use `safe_set` or `safe_add` (`site.conf:168`, `:195`), which never evict entries.
  - lua-nginx-module only frees expired entries from the least-recently-used end, at most 2 per write, and stops at the first unexpired entry. Nothing in the repo calls `flush_expired` or sets an `init_worker` timer.
  - Banning a solved cookie through `/kill` or the rate limiter creates an entry that lives up to 12 h (`:438`, `:465`).
- **Scenario:**
  1. The attacker solves one captcha and sends that cookie to `/kill`. The resulting 12 h ban soon becomes the oldest entry.
  2. Every short-lived entry inserted after it is then never freed, even once expired.
  3. Each captcha display bans the old queue cookie ([caphtml.lua:91](../../poc/front/nginx/endgame/resty/caphtml.lua#L91)). That costs nothing and runs at about 4 per second per circuit.
  4. About 520k entries fill the 128 MB dict. With a few hundred circuits that takes minutes.
  5. From then on, every correct captcha answer on that front gets a 503 until the pinned ban expires. The attacker can re-pin with cookies solved in advance.
  6. Existing sessions keep working, but bans and anti-replay entries also stop being stored.
- **Fix:**
  - Run `blocked_cookies:flush_expired()` every few seconds from an `init_worker_by_lua_block` timer on worker 0, and before the low-memory check.
  - Keep one-time consumption marks (≤90 s) in their own dict, separate from long bans.
  - Cap ban TTLs, for example at 1 h.
  - Alert on low free space.

**M-B. The selfcheck "mismatch" drop has no floor and can fire falsely, draining healthy fronts**

- **Where:**
  - The guard exempts `DROP_SELF_REPORTED_MISMATCH` from the floor ([guard.py:449-451](../../poc/balancer/guard.py#L449)).
  - Selfcheck reads its own intro points once, then fetches the published descriptor ([selfcheck.py:277-290](../../poc/front/selfcheck.py#L277)).
  - It flags any published intro point missing from its 1 h in-memory history for 2 consecutive successful fetches. Failed fetches don't reset the count (`:309-320`). It never compares revision counters.
- **Scenarios:**
  - **Flood-driven race.** Intro DoS limits are 30/s per intro point with 3 intro points. An intro point rotates after 16k–32k introductions, so the set changes every ~3–6 min under flood. If Tor uploads a new descriptor between selfcheck's own read and the fetch, the new intro point looks unknown. Two such races in a row produce "mismatch" and a drop with no floor.
    - Rough rate: about 1% per cycle when fetches are fast, and 5–10% when the host is saturated.
    - Multi-day floods can drain the fleet to one front. Each drop lasts until that front's next daily re-key.
  - **No attacker needed.** An HSDir that missed an upload serves the previous descriptor until Tor's next upload, 60–120 min later. Once the replaced intro point is more than 1 h old, it is gone from history. Two consecutive fetches hitting that HSDir then produce "mismatch".
- **Fix:**
  - Apply the floor to mismatch drops too, alerting at the floor.
  - In selfcheck, re-read its own state after the fetch and before comparing.
  - Treat a published descriptor with a lower revision counter than its own as stale.
  - Track every intro point seen since boot (bounded) instead of using the 1 h window.
  - Require the *same* unknown intro point to persist.

**M-C. The bandguards "one-time" exemption still closes the circuit one bandwidth event later (regression from the L-2 fix)**

- **Where:**
  - The patch sets `_hssr_joined_exempted` but leaves `dropped_cells_allowed` at 0 ([patch_bandguards.py:30-41](../../poc/front/patch_bandguards.py#L30)).
  - `dropped_read_cells()` is cumulative (`bandguards.py:84-86`). On the next bandwidth event, the same single dropped cell again fails the check at `:465` and the circuit is closed with a WARN.
  - The unit test asserts exactly this ([test_onionops.py:304-306](../../ops/tests/test_onionops.py#L304)).
  - My simulation: event 1 is exempted. On event 2, 4 more cells arrive and all are delivered, yet the circuit is closed with dropped still at 1.0.
- **Impact:**
  - N11's workaround is effectively undone, and the close now lands about a second into the session.
  - EndGame cookies are tied to the circuit ID. An affected visitor's next request comes on a new circuit and is re-queued, so they may never get from the queue to the captcha.
  - The same patch runs on the balancer, so it also kills the operator's admin-onion SSH, for example during `push-master-key`.
  - How bad this is depends on how often the race occurs. The project previously disabled bandguards entirely because of it.
- **Fix:**
  - On exemption, set `circ.dropped_cells_allowed = max(circ.dropped_cells_allowed, 1)`.
  - Fix the test: a count that stays at 1 must not close the circuit, and a count of 2 must close it.
  - On poc-live, compare the number of NOTICE exemptions with WARN closes.

### Low

- **L-A. The guard's heuristic drop still fires in two harmless cases; it is floored.**
  - The unreported-intro-point check still runs on copies the fork check has classified as stale ([introcheck.py:347-359](../../poc/lib/pocblog/introcheck.py#L347)).
  - Simulated:
    - A stale HSDir copy older than 1 h → `DROP_UNREPORTED` on its second hit.
    - `/status` lagging two guard cycles behind a forced rotation → `DROP_UNREPORTED`. Selfcheck's cycle is up to ~85 s versus the guard's 51–69 s.
  - The maximum `/status` age is 900 s (`guard.py:525`).
  - Fix: skip the check for stale copies, count unknowns only after `/status`'s `checked_at` has moved past the fetch, and lower the maximum age to about 180 s.
- **L-B. Balancer logs on `/run/ob` are never trimmed.**
  - `guard.log`, `tor.log`, `vanguards.log` and `onionbalance.log` sit on the 128 MB tmpfs ([bootstrap.py:537-540](../../ops/onionops/bootstrap.py#L537)); only the fronts trim logs.
  - After months of uptime, writes fail: the guard crash-loops and `push-master-key` fails.
  - Fix: run the same trim loop on the balancer.
- **L-C. The resolver's DNS rule opens a DNS path to every local process.**
  - Allowing `systemd-resolve` out on port 53 (`bootstrap.py:71-72`), combined with `oifname "lo" accept` and `IPAddressAllow=localhost`, lets any process query through the 127.0.0.53 stub.
  - On hosts where systemd-resolved is installed, an nginx/Lua compromise can exfiltrate data over DNS or reveal the provider's resolver.
  - Fix: pin the NTS hostnames in `/etc/hosts` and drop the resolver rules.
- **L-D. The daily unattended re-key can quietly remove fronts from service.**
  - A front whose SSH doesn't answer within 60 s is left out of `update-fronts`, which replaces `fronts.json` wholesale ([fleet.py:486-490](../../ops/onionops/fleet.py#L486); `balancer/ops_helper.py:209`).
  - A re-keyed front that takes longer than 180 s to come back aborts the run while left unregistered.
  - This now runs every day without alerting (`qubes.py:286-307`).
  - Fix: keep existing entries for skipped fronts, alert, and re-register the rest before aborting.
- **L-E. Selfcheck's `OSError` guard is incomplete.**
  - The `except` handler and the unconditional log line both call `log_line`, which raises on a full disk ([selfcheck.py:333-340](../../poc/front/selfcheck.py#L333)). That means a crash loop on a full tmpfs.
  - The fill vector itself is closed (M-2).
  - Fix: wrap `log_line` in the same guard.
- **L-F. The Tails statement is checked against a key from the same USB.**
  - `identity.gpg` is read from the transfer USB that carries the statement ([transport.py:798-806](../../ops/onionops/transport.py#L798)). Anyone who can write to the USB can replace both.
  - Fix: verify against an identity key or fingerprint pinned on the admin side.

### Info

- If the vault commits a promote but the reply is lost before `promoted` is saved, resuming the move promotes again (`cli.py:338-346`).
- Policy values are parsed with `bool()`, so the string `"false"` becomes True (`reconcile.py:88-90`; `front/ops_helper.py:206`).
- `tor_close_proxy`'s work queue is unbounded; nginx's timer limits cap it in practice.
- Small doc and text errors:
  - `DEPLOYMENT.md:88` omits the new DNS egress rules.
  - The cloud-init size warning text misattributes provider limits.
- A single lying front can block health-auth rotation for the whole fleet by reporting a duplicate health onion. This fails closed, but the error should name the offending front.
- A front whose clock is far ahead never has a stale `/status`; future `checked_at` values should be rejected.

## 3. Severity Tally

- Critical: 0
- High: 1
- Medium: 3
- Low: 6
- Verdict: **FAIL**
  - High: H-A (policy sync re-keys every front with no re-registration, causing a full outage).
  - Medium: M-A (cookie dict fill blocks captcha solves), M-B (false selfcheck "mismatch" drops with no floor), M-C (bandguards exemption closes circuits one event later).
