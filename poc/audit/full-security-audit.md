# Onion blog audit: security, architecture and implementation (read-only)

**The PoC isn't ready to go to production.** Two problems are critical:
- **Key custody after an address move is broken.** After a move, the next planned balancer reboot sends the stolen key, and the vault no longer has any copy of the live key.
- **The top goal was never tested.** Flood resistance has no tests at all, yet `run_all.py` and `SUMMARY.md` report green.

Several High findings also let a capable adversary get around stolen-key detection, the content signatures, or the address-recovery story.

How I checked: I read the spec, both plans, `SUMMARY.md`, `poc/audit/endgame.md`, and all first-party code under `poc/` (I did not audit the vendored crates or the upstream trees). I did not run the test suites. The only live checks were read-only: `docker inspect`, `docker exec … id/ls/stat`, `git rev-parse`, and `git status --no-optional-locks`. I edited nothing and restarted nothing.

---

## Critical

### C1. After `move_address.py`, the vault still exports the stolen master key, and the live key is destroyed
- **Where:** [vault.py:367-380](../../poc/operator/vault/vault.py#L367); [move_address.py:418-423](../../poc/runbooks/move_address.py#L418) and [move_address.py:466-472](../../poc/runbooks/move_address.py#L466); [reprovision_master.py:156](../../poc/runbooks/reprovision_master.py#L156)
- **What happens:**
  - The move pushes `backup.key` (B0) to balancer-b.
  - Then `rotate-backup` overwrites `backup.key` with B1.
  - Nothing ever writes `master.key`, so it still holds the compromised M0.
- **Scenario:** the next planned reboot of balancer-b (the production plan schedules this as the "Month 2" drill) runs `reprovision_master.py --key master`. That exports M0, the stolen key, onto balancer-b.
  - The live address B0 stops being published.
  - B0's key now exists only in balancer-b's RAM, so any reboot loses it for good.
  - A second move reads `vault status` and signs `supersedes: M0` instead of B0, so the statement chain breaks.
- **Why tests missed it:** s7 runs last ([run_all.py:86-87](../../poc/scenarios/run_all.py#L86)), and the plan then runs `provision.py --reset`. The state after a move is never exercised.
- **Fix:**
  - Add an atomic `vault.py promote-backup`: archive M0 as `compromised` (never exportable), move `backup.key` to `master.key`, and only then generate a new backup.
  - Make `export master` refuse any key marked compromised.
  - Add a scenario that does s7, then a planned reboot (s6), then a second move.

### C2. Flood resistance, the owner's #1 goal, is completely untested, and the suite reports green anyway
- **Where:**
  - `poc/flood/`, `s1b_break_level.py`, `s2_web_flood.py` and `s3_tor_flood.py` don't exist.
  - [run_all.py:127-128](../../poc/scenarios/run_all.py#L127) turns a missing driver into SKIP, and [run_all.py:226](../../poc/scenarios/run_all.py#L226) exits 0 with skips.
  - [SUMMARY.md:5](../../poc/results/SUMMARY.md#L5) reports "7 PASS, 0 FAIL".
  - The production plan calls flood testing "Optional" ([production.md:20-21](../../docs/superpowers/plans/2026-12-02-onion-blog-production.md#L20)) and keeps PoW and the intro DoS defense on by default ([:110](../../docs/superpowers/plans/2026-12-02-onion-blog-production.md#L110)).
- **What it breaks:**
  - Spec §3 says "every scenario in §8 runs … before any production spending" ([spec:63](../../docs/superpowers/specs/2026-11-27-onion-blog-design.md#L63)), and §8 (lines 430-431) says the PoC is done only when every scenario passes. The checkpoint with the owner never happened, because the break level L was never measured.
  - Plan review focus #1 (floods must not cause false drops) is validated only by the missing s2 and s3, and M1 shows the guard does false-drop under flood.
- **Fix:** build the flood driver. Treat a SKIP of a required scenario as a FAIL. Block production until s1b, s2 and s3 pass, and fix the SUMMARY wording.

---

## High

### H1. Stolen-key detection is defeated by also cloning the front's health onion
- **Where:** [introcheck.py:107-121](../../poc/lib/pocblog/introcheck.py#L107) adds whatever intro points the front reports to its "known" set. The health onion key sits on persistent disk ([front/entrypoint.py:265-266](../../poc/front/entrypoint.py#L265), [torrc-admin.tmpl:16](../../poc/front/torrc-admin.tmpl#L16)).
- **Scenario:** the seizure that yields the instance key (a live RAM image) also yields the health onion key. The attacker publishes the health onion descriptor with a higher revision counter and answers `/status` with `selfcheck: ok`, listing the rogue's intro points as its own. The guard never drops the front, in either Part A or Part B.
- **Why tests missed it:** s5 clones only the instance files ([s5_stolen_key.py:32-36](../../poc/scenarios/s5_stolen_key.py#L32)).
- **Fix:**
  - Stop letting a front's self-report whitelist intro points.
  - Detect forks on the balancer side: fetch from all responsible HSDirs, and flag conflicting or jumping revision counters and intro sets nobody has confirmed.
  - Generate the health key per boot on tmpfs.
  - Add an s5 Part C that clones the health onion too.
  - Correct the SUMMARY claim.

### H2. The self-check launders the rogue's intro points during the time-period overlap window
- **Where:** [selfcheck.py:290-306](../../poc/front/selfcheck.py#L290).
- **What happens:** when the blinded keys differ, the self-check matches only *relay fingerprints*, then records the published *auth keys* into its history and its `own_intro_points` as if they were its own.
- **Scenario:**
  - Anyone who knows the instance address can decrypt the real front's next-period descriptor and learn its intro relays.
  - The rogue opens its own intro points on the same relays and publishes only the next-period descriptor, with a higher revision counter.
  - The real front then reports the rogue's keys as its own.
  - Onionbalance fetches the rogue's descriptor during that window, so the rogue gets a share of readers for part of every day and is never dropped.
- **Fix:** never add published keys to history based on a relay match. Treat a blinded-key mismatch as `unknown`, or get the front's own next-period auth keys from tor and compare auth keys only.

### H3. Guard drops are lost on every balancer reboot, and a seized front is never dropped again
- **Where:** [balancer/entrypoint.py:111](../../poc/balancer/entrypoint.py#L111) recreates `dropped.json` on tmpfs as `[]`. [reprovision_master.py:28-56](../../poc/runbooks/reprovision_master.py#L28) rebuilds the config from the persistent `fronts.json`. [introcheck.py:123-124](../../poc/lib/pocblog/introcheck.py#L123) never drops a front before its first successful health report.
- **Scenario:** a front is seized, the rogue publishes, and the guard drops the front (Part B). The weekly update reboots the balancer, and the dropped front goes back into the master descriptor. The real front is gone, so no health report ever arrives and the decider returns KEEP forever. The rogue serves readers indefinitely.
- **Fix:** persist drops to disk (or remove the entry from `fronts.json` at drop time), and refuse to re-add a front that hasn't been re-keyed and re-registered.

### H4. `register_fronts.py` clears every drop and needs all 4 fronts to be reachable
- **Where:** [register_fronts.py:165](../../poc/runbooks/register_fronts.py#L165) sets `clear_names: list(FRONTS)`; [register_fronts.py:139-147](../../poc/runbooks/register_fronts.py#L139) loops over all fronts.
- **Scenario:**
  - Re-keying front3 also puts back a dropped, stolen-key front2 at its *current* (stolen) address.
  - If any front is down or seized, registration times out, so the operator can't run with 3 fronts. The production plan §6.4 runbook depends on doing exactly that.
- **Fix:** clear only the fronts that were re-keyed *and* whose address changed. Support registering N of M fronts.

### H5. Bundle verification has a check-then-use race: a signed file can be swapped for an unsigned one
- **Where:** gpgv checks the file by path at [bundle.py:194-198](../../poc/lib/pocblog/bundle.py#L194), it is opened again at [:213](../../poc/lib/pocblog/bundle.py#L213), and a third time to extract at [:342-343](../../poc/lib/pocblog/bundle.py#L342). The inbox directory is owned by the `inbox` user ([front/Dockerfile:26-27](../../poc/front/Dockerfile#L26)).
- **Scenario:**
  - An attacker holding the inbox key (for example after compromising op-admin) uploads a genuinely signed `bundle-(N+1)`.
  - They keep SFTP-renaming a malicious tar over it.
  - The manifest hashes are checked on the second read, which may be the malicious file, so arbitrary HTML or JS goes live.
  - Rejected files can be re-uploaded, so the attacker can retry as often as they like.
- **Impact:** this breaks the op-admin / op-sign separation that the design depends on.
- **Fix:** open once with `O_NOFOLLOW`, copy into a root-owned private staging directory, and run gpgv, the hash checks and extraction on that copy only.

### H6. The inbox processor follows the inbox user's symlinks, letting it place files as root in any directory
- **Where:**
  - [bundle.py:370-379](../../poc/lib/pocblog/bundle.py#L370): `rejected` lives inside the user-writable inbox, and `shutil.move` plus the `.reason` write follow symlinks.
  - [:411-413](../../poc/lib/pocblog/bundle.py#L411): `is_dir()` follows symlinks.
  - [front/sshd_config:20-22](../../poc/front/sshd_config#L20): `internal-sftp` without `-P symlink,hardlink`.
- **Scenario A:** the inbox user creates `upload/rejected -> /etc/nginx/sites-enabled` and uploads an unsigned `bundle-5.tar`. Root moves it there and writes `bundle-5.tar.reason`, so nginx fails at its next start and the front is down.
- **Scenario B:** a symlinked `bundle-N.tar` pointing at a huge file (for example `/proc/kcore` on a real VPS) hangs gpgv, which has no timeout, and activation stops.
- **Limit:** the fixed `bundle-N.tar` filenames reduce, but don't remove, the chance of escalating to code execution.
- **Fix:**
  - Keep `rejected/` root-owned and outside the chroot.
  - Use `lstat` / `O_NOFOLLOW`.
  - Restrict SFTP with `ForceCommand internal-sftp -P symlink,hardlink`.
  - Add subprocess timeouts and size limits or quotas.

### H7. nginx workers can read both Tor control cookies, breaking public/admin Tor isolation
- **Where:** [front/Dockerfile:67](../../poc/front/Dockerfile#L67) adds www-data to the debian-tor group. Both [torrc-public.tmpl:12](../../poc/front/torrc-public.tmpl#L12) and [torrc-admin.tmpl:11](../../poc/front/torrc-admin.tmpl#L11) set `CookieAuthFileGroupReadable 1`.
- **Live check:** `www-data` is in group `debian-tor`, and both cookies are `0640 debian-tor`.
- **Scenario:** remote code execution in nginx, LuaJIT or Lua (as www-data) gives full control of the admin/health tor (port 9152). The attacker can remap the health port to lie to the guard, halt either tor, or read guard data.
- **Fix:**
  - Make the admin cookie readable by root only; all its consumers already run as root.
  - Put a filtering proxy in front of port 9051 that allows only `CLOSECIRCUIT <id>`, for nginx to use.

### H8. The production firewall has no outbound filtering
- **Where:** [production.md:85-87](../../docs/superpowers/plans/2026-12-02-onion-blog-production.md#L85) drops inbound traffic only.
- **Scenario:** any code execution (nginx/Lua, the captcha, the Python daemons, sshd) can send one packet to the clearnet. That reveals the VPS IP, and the adversary can then DDoS it directly or pressure the provider, bypassing every Tor-layer defense.
- **Fix:**
  - Set the nftables output policy to drop, and allow only `meta skuid debian-tor` plus explicitly allowed update/NTP traffic.
  - Apply systemd `IPAddressDeny=any` to the nginx and Python units.
  - Test that www-data can't reach the internet.

### H9. `watch_balancer.py` can't detect a master-key hijack, and it can mark the balancer compromised on its own
- **Where:**
  - It checks only that the revision counter advances ([watch_balancer.py:72-75](../../poc/runbooks/watch_balancer.py#L72) and [:386-394](../../poc/runbooks/watch_balancer.py#L386)). It has no reboot (`boot_id`) check.
  - It writes `compromised` by itself ([:199-208](../../poc/runbooks/watch_balancer.py#L199) and [:400-408](../../poc/runbooks/watch_balancer.py#L400)).
- **Scenario 1:** an attacker holding the master key publishes descriptors with higher revision counters. The watcher reports "healthy" while readers go to the attacker's intro points.
- **Scenario 2:** an ISP-level adversary blocks the operator's bridges for 30 minutes. That permanently sets `compromised` and forces an address move. The spec says "the operator confirms; nothing moves automatically".
- **Fix:**
  - Decrypt the master descriptor and check that every intro point belongs to a known front.
  - Compare `boot_id` over SSH.
  - Tell an operator-side network failure apart from a balancer failure.
  - Require human confirmation before setting the `compromised` latch.

### H10. Old address statements can be replayed, and the reader instructions don't pin fingerprints
- **Where:** [statement.py:104-134](../../poc/lib/pocblog/statement.py#L104) and [vault.py:313-354](../../poc/operator/vault/vault.py#L313) have no expiry or serial number. The verify page tells readers to run `gpg --verify` without checking a fingerprint ([verify.md:11](../../poc/operator/build/site/content/verify.md#L11) and [:15](../../poc/operator/build/site/content/verify.md#L15)).
- **Scenario:** whoever hijacks the old address serves the *genuine* earlier statement ("current: <old address>"). It verifies.
- **Why tests missed it:** s7 tests only a forgery signed with an attacker's key ([s7_address_move.py:369-389](../../poc/scenarios/s7_address_move.py#L369)).
- **Fix:**
  - Add `serial:` and `valid-until:` fields and re-issue statements periodically.
  - Tell readers to check the pre-announced backup address and the newest `issued` date.
  - Change the verify instructions to `gpgv --keyring <pinned-identity.gpg>`.

### H11. The balancer-impersonation residual risk is understated, and the mitigation the spec asked for isn't implemented
- **Where:** [SUMMARY.md:51-55](../../poc/results/SUMMARY.md#L51) and [production.md:148](../../docs/superpowers/plans/2026-12-02-onion-blog-production.md#L148) state the risk. [reprovision_master.py:121-151](../../poc/runbooks/reprovision_master.py#L121) gates only on timestamps stored on the operator side. The SSH host key and admin onion key persist on disk ([balancer/entrypoint.py:54-81](../../poc/balancer/entrypoint.py#L54)).
- **Scenario:**
  - A disk copy taken at *any* earlier time is enough, for example a live snapshot or a provider backup.
  - With it, the attacker hijacks the admin onion (higher revision counter) and waits for the next planned window, which the monthly drill makes predictable.
  - The pinned host key matches, so the operator sends `master.key`.
- **Fix:** use a per-boot host key and admin onion key, with the fingerprint fetched out-of-band (provider console over Tor) after each planned reboot. Alternatively, use a remote LUKS unlock with a key kept offline. Correct the residual-risk text.

### H12. op-admin's root SSH plus arbitrary remote Python makes an op-admin compromise equal to master-key theft
- **Where:** [common.py:125-167](../../poc/runbooks/common.py#L125) (`op_ssh` / `op_ssh_python` run arbitrary code as root); [ssh_config.tmpl:3](../../poc/operator/admin/ssh_config.tmpl#L3) (`User root`).
- **Scenario:** a compromised op-admin, the only networked qube, reads `/run/ob/master.key`. That bypasses the dom0 `ask` policy on the vault. The gating state files also live on op-admin itself.
- **Fix:** on the balancer, use a dedicated user with a forced-command allowlist: write-only key ingestion and config pushes, with no way to read the key back.

### H13. The published `source.md` and the rendered dates leak when and where the author writes
- **Where:**
  - [publish.py:51-73](../../poc/operator/build/publish.py#L51) copies the Markdown verbatim: front-matter `date` with timezone offset and seconds, `lastmod`, and `<!-- notes -->` that aren't rendered but are published.
  - [leakcheck.py:379-396](../../poc/lib/pocblog/leakcheck.py#L379) never scans `.md` files.
  - The `<time>` elements show seconds ([single.html:5](../../poc/operator/build/site/layouts/_default/single.html#L5), [list.html:12](../../poc/operator/build/site/layouts/_default/list.html#L12)).
  - `hugo new` stamps local time with an offset.
- **Fix:**
  - Allowlist and normalize front-matter keys.
  - Force date-only or `T00:00:00Z`; reject offsets.
  - Strip HTML comments.
  - Scan the `.md` output too.
  - Render dates to the day only.

---

## Medium

### M1. Floods can trigger false, permanent drops
- **Where:** [introcheck.py:129-140](../../poc/lib/pocblog/introcheck.py#L129).
- **Scenario:** with the health endpoint unreachable and legitimate intro-point rotation under flood, a front is dropped after 2 checks (about 2 minutes), and only manual action re-adds it. Doing this to each front in turn drains capacity. This contradicts spec §6.6 ([spec:270-275](../../docs/superpowers/specs/2026-11-27-onion-blog-design.md#L270)).
- **Also:** when the last front is dropped, `dropped.json` lists it, but the config still serves it ([guard.py:352-369](../../poc/balancer/guard.py#L352)).
- **Fix:** while health is unreachable, alert instead of auto-dropping, and keep a minimum number of fronts.

### M2. Front guards and vanguards are re-chosen on every reboot
- **Where:** the front's tor DataDirectory is on tmpfs ([torrc-public.tmpl:4](../../poc/front/torrc-public.tmpl#L4)), and so is the vanguards state file ([vanguards.conf:4](../../poc/front/vanguards.conf#L4)).
- **Scenario:** every re-key, weekly reboot or crash picks new guards and vanguards, which speeds up guard discovery. Once the adversary knows a front's IP, they can DoS it directly.
- **Fix:** persist the tor state and the vanguards state on disk; keep only `HiddenServiceDir` on tmpfs.

### M3. The balancer, the highest-value host, runs no full vanguards
- **Where:** [balancer/torrc.tmpl](../../poc/balancer/torrc.tmpl#L1).
- **Scenario:** its HSDir uploads and its polling of the fronts every 60 seconds are endpoints an adversary can observe.
- **Fix:** run the vanguards add-on on the balancer and add jitter to the polling interval.

### M4. Solved captcha cookies are cheap to obtain in bulk
- **Where:** only 50 challenges per 5-minute rotation ([caphtml.lua:62](../../poc/front/nginx/endgame/resty/caphtml.lua#L62), [endgame_helper.py:24](../../poc/front/endgame_helper.py#L24)). A solved cookie lasts 12 hours and works on any circuit ([cap.lua:252-258](../../poc/front/nginx/endgame/lua/cap.lua#L252)).
- **Scenario:** a solver farm hashes each image once and then mints unlimited cookies, at 8 requests/s each.
- **Fix:** a larger challenge pool or per-request generation, shorter sessions, and a cap on circuits per cookie.

### M5. Attackers can fill the blocked-cookie table and evict real bans
- **Where:** [site.conf:268-273](../../poc/front/nginx/endgame/site.conf#L268) and [:297-303](../../poc/front/nginx/endgame/site.conf#L297) store the raw cookie string the attacker sends.
- **Scenario:** an attacker fills the 128 MB shared dict through `/kill`, and genuine bans get evicted.
- **Fix:** validate or decrypt the cookie first, store a token hash, and use `safe_set`.

### M6. `kill_circuit` opens a new control connection for every rate-limited request
- **Where:** [site.conf:182-241](../../poc/front/nginx/endgame/site.conf#L182).
- **Scenario:** each one authenticates separately, which loads tor's single-threaded main loop during a flood.
- **Fix:** de-duplicate by circuit ID with a TTL, and reuse one connection.

### M7. PoW on the instances gives priority only to attackers
- **Where:** PoW is enabled on the instance onions ([front/entrypoint.py:311-319](../../poc/front/entrypoint.py#L311)).
- **Scenario:** readers who come through the master descriptor always send effort 0. Only someone who knows an instance address (from a seized front or balancer) can solve PoW and jump the queue.
- **Fix:** default it to off until s3 shows a benefit.

### M8. The vanguards add-on is an unaudited development snapshot running as root
- **Where:** `v0.3.1-138-g6aea6ce` (2026-11-18), 138 commits past the last tag, with no build-time hash check ([front/Dockerfile:30-32](../../poc/front/Dockerfile#L30)). It runs as root with control-port access.
- **Fix:** pin a tagged or reviewed release, diff-review it, and verify it at build time.

### M9. The secret and leak checks have gaps
- **Where:** [leakcheck.py:28](../../poc/lib/pocblog/leakcheck.py#L28), [publish.py:19](../../poc/operator/build/publish.py#L19).
- **Secrets missed:**
  - `.tgz`, `.xz`, `.bz2`, `.zst` and `.rar` archives (a compressed key passes); this is exactly the Paris/Dread failure.
  - Binary (non-armored) OpenPGP secret-key exports.
  - `ED25519-V3:` keys and base64-encoded `hs_ed25519_secret_key`.
- **Site leaks missed:**
  - SVG and PDF files are neither scanned nor stripped; Inkscape stores absolute paths that include the username.
  - JPEG APP13/COM segments and the PNG `tIME` chunk.
  - Meta-refresh, `<base>` and SVG `href` pointing outside the site.
- **Fix:** allowlist the file types allowed in the output, and add these patterns.

### M10. Signatures don't cover what readers actually see
- **Where:** each signature covers only `source.md`. The HTML is unsigned, and the `.sig` on the manifest isn't published.
- **Scenario:** a rogue front serves altered HTML, or swaps in another or older post together with its valid signature.
- **Fix:** publish a clear-signed manifest of paths and hashes for each bundle.

### M11. Most services run as root, and the containers aren't hardened
- **Where:**
  - Onionbalance runs as root on the master-key host and parses descriptors from the network ([balancer/supervisord.conf:41-47](../../poc/balancer/supervisord.conf#L41)).
  - guard, health, selfcheck and activate also run as root.
  - Live inspection shows no `cap_drop`, `no-new-privileges`, `read_only` or `pids_limit` on any container.
- **Fix:** in production, use dedicated users with systemd sandboxing.

### M12. The upload step extracts a tar without a safety filter in op-admin
- **Where:** [runbooks/publish.py:32](../../poc/runbooks/publish.py#L32) calls `tf.extractall(path=stage)` with no filter.
- **Scenario:** a malicious tar from op-sign can write outside the staging directory in op-admin, which holds every key.
- **Fix:** use `filter="data"`.

### M13. `reprovision_master.py --key backup` has no gate at all
- **Where:** [reprovision_master.py:121-125](../../poc/runbooks/reprovision_master.py#L121).
- **Scenario:** it skips the confirmation and the compromised check, and will push the offline backup key to any target, including a balancer already marked compromised.
- **Fix:** require `--confirmed`, and refuse compromised targets.

### M14. The vault has a single point of failure
- **Where:** the identity key and the backup master key exist only in the vault. The identity key has no passphrase and never expires ([vault.py:96-113](../../poc/operator/vault/vault.py#L96)).
- **Impact:** losing the vault qube means statements can never be signed again.
- **Fix:** add a backup/escrow procedure, a passphrase, and an expiry.

### M15. `move_address.py` isn't transactional
- **Where:** [move_address.py:418-514](../../poc/runbooks/move_address.py#L418).
- **Scenario:** a failure partway through leaves the vault, the fronts and the statement inconsistent. It also needs all 4 fronts to be up.
- **Fix:** make the steps resumable and record progress.

### M16. HTTP headers reveal the build day
- **Where:** file mtimes in the bundle are set to the build time, so `Last-Modified` and `ETag` show the build day (operator activity) rather than the activation slot ([bundle.py:72-82](../../poc/lib/pocblog/bundle.py#L72)).
- **Fix:** turn off `etag` and Last-Modified, or set the build timestamp to the slot.

### M17. Weak cookie randomness can lead to forged captcha cookies
- **Where:** the cookie token comes from `math.random` with a 32-bit seed ([cap.lua:57](../../poc/front/nginx/endgame/lua/cap.lua#L57), [random.lua:49-52](../../poc/endgame/vendor-lua/resty/random.lua#L49)), and the IV is derived deterministically from it.
- **Scenario:** a seed collision reuses a GCM nonce, which allows forged cookies. Workers reseed on the nginx reload every 300 seconds.
- **Note:** the production plan's fix is correct; add a test for it.

---

## Low

- **L1. The egress check can be fooled.** It matches IPs as substrings, so `1.2.3.4` matches `11.2.3.45` ([egress/check.sh:61-65](../../poc/egress/check.sh#L61)), and it only checks one point in time.
- **L2. No DNS-leak test for tornet.** `check_base` tests only the IP route.
- **L3. Missing local images may be pulled from Docker Hub over the clearnet.** No `pull_policy` is set, and Dockerfiles use `FROM poc-base` / `FROM poc-front-test`, which can trigger lookups for project-specific names such as op-vault, balancer and rogue.
- **L4. Silent activation failures.** gpgv has no timeout, and activation silently idles if the keyring is missing ([activate.py:35](../../poc/front/activate.py#L35)).
- **L5. No upper bound on the bundle version number.** A typo such as v1000 instead of v100 locks out all future bundles ([bundle.py:419](../../poc/lib/pocblog/bundle.py#L419)).
- **L6. sshd hardening.** Neither sshd config sets `DisableForwarding yes`, and streamlocal forwarding defaults to on. Prefer a non-root admin user.
- **L7. Unbounded disk use.** Old releases and rejected uploads are never cleaned up, and there's no quota.
- **L8. `run_all.py` skips checks.** It leaves out check_base, check_front, check_endgame_front and check_operator, and skips check_balancer when the balancer is provisioned ([run_all.py:40-57](../../poc/scenarios/run_all.py#L40)).
- **L9. Unauthenticated NTP.** Clock tampering can misfire activation slots or break tor consensus. Use NTS or a sanity check.
- **L10. EndGame fails open in a few places.** Its access phase has `return` paths that let the request through ([cap.lua:128-132](../../poc/front/nginx/endgame/lua/cap.lua#L128), [:204-207](../../poc/front/nginx/endgame/lua/cap.lua#L204), [:348-351](../../poc/front/nginx/endgame/lua/cap.lua#L348)). Make them `ngx.exit(500)`.
- **L11. Idle connections can be held open.** `keepalive_timeout 600s` combined with about 16k worker connections ([nginx.conf:25](../../poc/front/nginx/endgame/nginx.conf#L25)).

## Gaps before production (informational)

- The comparison with the signed EndGame archive is still pending.
- There's no integrity-probe runbook (spec §6.6).
- There's no monitoring or alerting outside the workstation, so the guard's permanent auto-drops go unseen until the operator checks in.
- There's no runbook for rotating or revoking the content key.
- Host hardening is missing `fs.suid_dumpable=0`, a `core_pattern` setting, disabled kdump, and outbound filtering (H8).

---

## Verdict

**What is solid:**
- PoC network isolation: an internal Docker network; apt and git over Tor through bridges; the base image pinned by digest; bridge lines kept outside the repo.
- Tar verification: member types, path traversal, truncation, duplicates and manifest hashes are all checked; bundles are deterministic; rollback is blocked; slot timing is correct.
- Address statements: only the signed text is parsed (`gpgv --output`).
- Front secrets: per-boot EndGame keys and instance keys are on tmpfs, `access_log` is off, and nothing listens outside loopback.
- The EndGame trim was disciplined: GoBalance, the tor patch, the prebuilt captcha binary and `resty.tgz` are excluded; Rust crates are vendored and locked; nginx modules come from Debian packages; the IPv6 circuit-ID bug is fixed.
- Access control: client-authorized admin and health onions, per-machine keys, and pinned SSH host keys.
- Fail-closed gates for the compromised latch and the planned-reboot window.

**Fix before production:**
- C1 and C2.
- Detection integrity: H1, H2, H3, H4 and M1.
- Inbox: H5 and H6.
- Isolation and exposure: H7, H8 and H12.
- Hijack response: H9, H10 and H11.
- Authorship metadata leaks: H13.
- Then the Medium findings, especially M2, M8, M9 and M13.

Re-run the full §8 suite, with SKIP counted as FAIL, plus new tests for: the state after a move, health-onion cloning, the overlap-window rogue, persistence of drops across a balancer reboot, inbox symlinks and the swap race, and statement replay.
