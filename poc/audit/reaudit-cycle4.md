## Cycle 4 re-audit: Tor v3 Onion Blog

**Verdict: FAIL.** There are 0 Critical, 0 High, 2 Medium and 3 Low findings. C2 is excluded as you instructed.

All Cycle-3 findings are fixed except L-A, which is partial. H-A, M-A and M-C are fully fixed. M-B is fixed apart from one small leftover race, which is part of Low-1. Both Mediums are newly identified:
- **N-1:** the guard falsely drops healthy fronts under sustained intro-point flooding, because it truncates the intro-point list each front reports.
- **N-2:** three root helpers follow symlinks that a compromised Tor process (user `debian-tor`) can plant. One of these was introduced by the H-A fix. On the balancer this exposes `master.key`.

**How I ran this:**
- Read-only. Afterwards `find -newer <start marker>` showed no changed repo files and `git status` matched the session start. Nothing was staged or committed, no containers were touched, and `bridges.conf` was not read.
- I ran stdlib simulations from `/tmp/audit4` with `python3 -I -B`. I used `-B` because `-I` ignores `PYTHONDONTWRITEBYTECODE`.
  - `ops/tests/test_onionops.py`: 20/20 pass.
  - `test_introcheck.py`: 18/18 pass, through a pytest stub.
  - Guard `run_cycle` with stubbed fetches (floor and future `checked_at`).
  - A multi-cycle selfcheck loop with stubbed Tor reads (4 scenarios).
  - The guard systemd patch: all 4 replacements apply and the result compiles.
  - A truncation scenario for N-1 and a symlink-following check for N-2.

## 1. Cycle-3 finding verification

| ID | Prior Severity | Status | Evidence |
|---|---|---|---|
| H-A | High | **FIXED** | `ENDGAME_FILTER=on` is in the default `front.env` ([bootstrap.py:118-125](../../ops/onionops/bootstrap.py#L118)). `--render-only` only re-renders `torrc-public`; it never touches the instance or health keys or the EndGame secrets (`:386-404`). Tor-public reloads on SIGHUP (`:612`), and tor-admin and sshd use `Wants=` (`:624`, `:641`). `set-policy` runs render plus `systemctl reload` and never restarts prepare ([front/ops_helper.py:228-251](../../poc/front/ops_helper.py#L228)). Bool parsing is strict on both sides (`ops_helper.py:190-201`, [reconcile.py:50-63](../../ops/onionops/reconcile.py#L50)). `diff_fleet` compares live instance and health onions against `fronts.json` (`:308-319`), and `apply` re-registers after a reload (`:478-479`, `:495-497`). The render-only temp file adds a new case of N-2(c). |
| M-A | Medium | **FIXED** | The dicts are split 64m/64m ([nginx.conf:21-22](../../poc/front/nginx/endgame/nginx.conf#L21)). Bans are capped at 1 h, and short (≤90 s) marks go to `consumed_challenges` ([site.conf:115-154](../../poc/front/nginx/endgame/site.conf#L115), `:182-195`). Expired entries are flushed before the free-space check (`:203`), and a worker-0 timer sweeps every 5 s and warns on low space (`:439-464`). `cap.lua:172` checks both dicts. Filling `consumed_challenges` now needs about 4k captcha displays per second, each roughly 40 KB, held continuously on one front. That exceeds what one Tor instance can serve, and the dict recovers within 90 s once the flood stops. |
| M-B | Medium | **FIXED** (Low residual → Low-1) | The floor now applies to every drop. Simulated: 4 "mismatch" reports gave 2 drops and 2 `ALERT_MIN_FRONTS_FLOOR` ([guard.py:473-482](../../poc/balancer/guard.py#L473)). In selfcheck: a since-boot set of 2048 keys ([selfcheck.py:256-277](../../poc/front/selfcheck.py#L256)), a re-read after the fetch (`:324-340`), a revision-counter stale check (`:353-356`), and a same-key streak (`:363-375`). Simulated: a race on two consecutive cycles stays `ok`, a stale lower-rev copy stays `ok`, and a rogue higher-rev clone gives `mismatch` on the second fetch. |
| M-C | Medium | **FIXED** | `dropped_cells_allowed = max(...,1)` on exemption ([patch_bandguards.py:37](../../poc/front/patch_bandguards.py#L37)). The cumulative test covers count 1 staying open and count 2 closing ([test_onionops.py:301-313](../../ops/tests/test_onionops.py#L301)), and it passes. |
| L-A | Low | **PARTIAL** (→ Low-1) | Stale copies are skipped ([introcheck.py:351](../../poc/lib/pocblog/introcheck.py#L351)). An identical snapshot is not counted twice (`:359-368`). Max age is 240 s and future timestamps beyond 60 s are rejected (`guard.py:445`, `:551`). Not done: requiring `checked_at` to be later than the fetch. |
| L-B | Low | **FIXED** | `O_NOFOLLOW` + `fstat` regular-file check + `ftruncate` over 4 MiB, run every cycle (`guard.py:72-96`, `:503-504`). |
| L-C | Low | **FIXED** | No port-53 rules remain (`bootstrap.py:59-70`). NTS hostnames are pinned in `/etc/hosts` at install (`:1060-1071`). Minor item in Info I-4. |
| L-D | Low | **FIXED** | Skipped fronts that were not re-keyed keep their existing `fronts.json` entries ([fleet.py:510-535](../../ops/onionops/fleet.py#L510)). A staggered failure prints `ALERT` to stderr, re-registers the remaining fronts, and makes the unit fail (`:1080-1096`). |
| L-E | Low | **FIXED** | `log_line` catches `OSError` (`selfcheck.py:30-37`), and the write-error path is safe (`:391-394`). |
| L-F | Low | **FIXED** (Low residual → Low-3) | Statements are checked with `gpgv` against the admin-pinned `<admin_home>/keys/identity.gpg`, the verified body is parsed, and fields must match ([transport.py:795-830](../../ops/onionops/transport.py#L795)). |
| Info: double promote | Info | **FIXED** | `vault_status()` is checked before `vault_promote_backup()` ([cli.py:338-351](../../ops/onionops/cli.py#L338)). |
| Info: `bool("false")` | Info | **FIXED** | `_parse_bool` on both sides, as above. |
| Info: close-proxy queue | Info | **FIXED** | `BoundedSemaphore(2×workers)` with a 503 reply on overflow ([tor_close_proxy.py:181-214](../../poc/front/tor_close_proxy.py#L181)). Trade-off noted in I-5. |
| Info: doc/text errors | Info | **FIXED** | `DEPLOYMENT.md:88` now covers DNS, and the cloud-init warning text is corrected (`cloudinit.py:101-109`). |
| Info: lying front blocks rotation | Info | **FIXED as scoped** | The error now names both fronts ([balancer/ops_helper.py:293-298](../../poc/balancer/ops_helper.py#L293)). It still fails closed, by design. |
| Info: future `checked_at` | Info | **FIXED** | `guard.py:445`. Simulated: a +1 h timestamp is treated as `health=stale` and the front is kept. |

## 2. Detailed findings

### Critical
None. C2 is excluded per your instruction.

### High
None.

### Medium

**N-1. The guard truncates each front's reported intro points to 12, so sustained intro-point flooding makes it drop healthy fronts down to the floor**

- **Where:**
  - [introcheck.py:249-258](../../poc/lib/pocblog/introcheck.py#L249): `bounded = (recent[:12] + own[:12])[:12]`, with `_MAX_REPORTED_INTROS = 12` (`:173`).
  - Selfcheck sends `recent_intro_points` as `sorted(known_recent)` over a 1 h window ([selfcheck.py:387](../../poc/front/selfcheck.py#L387)). The sort is alphabetical (base64), not by recency.
  - Once `recent` has 12 or more entries, `own_intro_points` is dropped entirely, and current keys that sort past position 12 never reach the guard's history. `DROP_UNREPORTED_INTRO_POINTS` follows after 2 distinct snapshots (`:366-370`).
  - This code predates Cycle 3, but nobody had reported it before.
- **Scenario:**
  - Intro DoS defense caps each intro point at 30/s (`bootstrap.py:355-357`). Tor rotates an intro point after 16k–32k INTRODUCE2 cells, so a saturating flood rotates each slot every 9–18 min.
  - That gives 10–20 retired keys plus 3 current keys in the 1 h window, which is 13–23 keys.
  - Simulated with an honest front, fresh `/status`, and published keys equal to its own (18 keys; current keys at sorted positions 15, 13 and 4): cycle 0 KEEP, cycle 1 `DROP_UNREPORTED_INTRO_POINTS`.
  - The attacker only has to keep flooding for about 1 h. The guard then drains the fleet to `min_active_fronts=2`.
  - The drops persist until each front's next re-key; `update-fronts` only clears re-keyed fronts. So the master descriptor loses half its intro points during exactly the threat the design ranks first.
- **Fix:**
  - In the guard, always take `own_intro_points` first, then fill from `recent`.
  - Raise the cap to about 64. A 1 h window under flood is around 25 keys.
  - In selfcheck, emit `recent_intro_points` sorted by last-seen, newest first.
  - Add a test with 18 or more recent keys.

**N-2. Root helpers follow symlinks that `debian-tor` controls, so a compromised Tor process can escalate to root (and on the balancer, read `master.key`)**

Both Tor processes on a front and the balancer's Tor run as `debian-tor`. Three root code paths follow symlinks in directories that `debian-tor` can write to. The kernel's `fs.protected_symlinks` only protects sticky *world*-writable directories. `/run/onion` is 1775 root:debian-tor, and the health directories are 0700 owned by `debian-tor`, so neither is covered. I confirmed in `/tmp` that these exact statements follow a planted symlink.

- **(a) Front, deterministic (pre-existing).**
  - [front/ops_helper.py:152-156](../../poc/front/ops_helper.py#L152) runs `live_dir.mkdir(exist_ok=True)`, `os.chown(live_dir, tor_uid, tor_gid)` and `os.chmod(live_dir, 0o700)` on `/run/onion/health-onion/authorized_clients`. Its parent is owned by `debian-tor` (`bootstrap.py:418-422`).
  - Attack: compromised Tor replaces `authorized_clients` with a symlink to `/opt/front`. The next `set-health-auth` or `move-update` (every `register_fronts`, i.e. daily) makes root hand `/opt/front` to `debian-tor`.
  - The attacker then replaces `prepare.py`, which root runs at every boot, including the daily re-key reboot. Pointing it at `/usr/local/sbin` (to replace `onion-ops-helper`) works too.
  - The result is root that survives re-keys, which defeats M-5's ≤24 h clone bound.
- **(b) Balancer, race (pre-existing).**
  - `gen-health-auth` writes into `/var/lib/poc/health-client-auth`, owned by `debian-tor` (`bootstrap.py:560-561`).
  - It goes through `_atomic_write_bytes`, which does `mkstemp`, write, `fsync` to persistent disk, then a path-based `os.chown` and `os.chmod` ([balancer/ops_helper.py:30-46](../../poc/balancer/ops_helper.py#L30), `:302`).
  - Attack: watch the directory with inotify and, during the millisecond `fsync` window, swap the temp name for a symlink to `/run/ob/master.key`. Root then gives the master key to `debian-tor`.
  - The front's `_atomic_write(live_dir/"balancer.auth")` has the same race (`front/ops_helper.py:30-46`).
- **(c) Front, introduced by the H-A fix.**
  - `--render-only` writes to the fixed path `/run/onion/.torrc-public.tmp` with `write_text`, `chown` to root:debian-tor and `chmod 0640` ([bootstrap.py:378-383](../../ops/onionops/bootstrap.py#L378)), at runtime while Tor is running.
  - A pre-planted symlink lets the attacker overwrite any root-owned file with torrc text, for example `/etc/nftables.conf` (the firewall fails to load at boot) or `sudoers.d` (the admin path dies).
- **Severity:** Medium. It needs prior code execution in a Tor process, but it bypasses the deliberate isolation of the master key and of root on the front.
- **Fix:**
  - Use `os.fchown`/`os.fchmod` on the descriptor `mkstemp` returns, before closing it, everywhere.
  - Open debian-tor-owned directories with `O_DIRECTORY|O_NOFOLLOW`, check `st_uid`, and do all operations relative to that `dir_fd` with `follow_symlinks=False`.
  - Use `mkstemp` in `/run/onion` for the torrc temp file; the sticky bit then blocks the swap.
  - Alternatively, make `authorized_clients` and `health-client-auth` root-owned and group-readable by `debian-tor`.

### Low

- **Low-1. Leftover false-drop races in the guard and selfcheck (L-A partial plus M-B residual; both floored).**
  - **Guard:** "same snapshot" only removes *identical* snapshots ([introcheck.py:359-368](../../poc/lib/pocblog/introcheck.py#L359)). If a rotation lands right after selfcheck's post-fetch read but before the guard's fetch, two distinct snapshots both lack the new key, and the guard returns `DROP_UNREPORTED`.
  - **Selfcheck:** when both own-state reads fail, it still compares against its old history ([selfcheck.py:363](../../poc/front/selfcheck.py#L363)). Simulated: two failed reads during a legitimate rotation gave `mismatch`. A remote crash-loop of tor-public could trigger this.
  - **Fix:** count an unknown key only when `checked_at` is later than the fetch time; set status to `unknown` and leave the streak unchanged when `own_state_after is None`.
- **Low-2. `set-policy` reports the policy it wants, not the one in effect, and does not retry a failed render.**
  - `front.env` is written before the render (`front/ops_helper.py:225`), and `changed` is computed from `front.env` alone. If `--render-only` fails, a retry sees no change and returns `ok`, and `status` shows the new policy while Tor runs the old torrc.
  - `POW_QUEUE=1` is also silently dropped when `tor_has_pow()` is false (`bootstrap.py:361-367`), yet `status` reports `POW_QUEUE=1`.
  - **Fix:** compare the rendered torrc against the live one, and report the effective PoW and IntroDoS state.
- **Low-3. Tails trust anchors (L-F residual).**
  - Nothing ever creates `<admin_home>/keys/identity.gpg`, and DEPLOYMENT.md Option B doesn't say to create it. So a Tails `move-address` stops at phase 5, after the promote has already happened. The operator then has to pin the key during the emergency, which is trust-on-first-use.
  - `verify_integrity` in Tails mode still trusts `identity.gpg` and `content.gpg` from the USB ([fleet.py:902-947](../../ops/onionops/fleet.py#L902); `transport.py:761-767`).
  - **Fix:** add a key-ceremony step that pins both keys by fingerprint, and use the pinned keyrings in `verify`.

### Info

- **I-1.** `flush_expired(0)` walks the whole dict while holding the shared-memory mutex. It runs on every correct solve and on every `no memory` retry (`site.conf:188`, `:203`, `:225`). Cheap at feasible fill levels, but use a bounded count on request paths and leave full sweeps to the timer.
- **I-2.** `ENDGAME_BAN_MAX_TTL=3600` means a banned 12 h session cookie works again after 1 h (`site.conf:143-145`). This is an accepted trade-off; document it.
- **I-3.** It is unverified whether SIGHUP pushes IntroDoS or PoW changes to intro points that are already established. Tor sends the DoS parameters at ESTABLISH_INTRO. Check this on poc-live.
- **I-4.** If `getent` fails, `install.sh` pins nothing and carries on, which leaves chrony with no time source after lockdown. The pins are never refreshed (`bootstrap.py:1066-1071`). Make `install.sh` fail when no NTS host was pinned.
- **I-5.** The close-proxy silently drops CLOSECIRCUIT requests when more than 32 are pending, and holds its lock across a 2 s `readline` (`tor_close_proxy.py:114-132`, `:196-205`). Count the drops.
- **I-6.** `ops/README.md:33` still says `apply` restarts tor-public. It now sends SIGHUP.

## 3. Severity Tally

- Critical: 0
- High: 0
- Medium: 2
- Low: 3
- Verdict: **FAIL**
  - N-1: intro-point truncation makes the guard drain healthy fronts to the floor under sustained intro flooding.
  - N-2: root helpers follow symlinks controlled by `debian-tor`. That gives root on fronts, and `master.key` exposure on the balancer through a race. One instance, (c), was introduced by the H-A fix.
