# Cycle 2 re-audit: Tor v3 Onion Blog (`poc/`, `poc-live/`, `ops/`, `docs/`)

**Verdict: FAIL.** There is 1 High and 6 Medium findings, and no Criticals. C2 is excluded as you instructed.

The worst problem is new: the balancer guard's stolen-key detection (H1) permanently drops healthy fronts after ordinary Tor events, and nothing stops it draining the fleet. Most prior fixes are real; 14 of the 24 prior findings are fixed.

Scope of what I ran: no repo files were modified, nothing was staged or committed, and no containers were touched. `bridges.conf` was not read. The only code I executed was a stdlib simulation of `DropDecider` from `/tmp` with bytecode writes disabled. I did not run the test suites.

## 1. Prior-finding verification

| ID | Prior | Status | Evidence |
|---|---|---|---|
| N1 | High | **FIXED** | Strict cookie parser rejects duplicates and non-canonical base64 and round-trips the value ([site.conf:76-117](../../poc/front/nginx/endgame/site.conf#L76)). The per-cookie rate limit is keyed on the decoded token, set in the rewrite phase (`:276`, `:296`, `:368-370`). Bans key on SHA-256 of the token via `safe_set` ([cap.lua:86-97](../../poc/front/nginx/endgame/lua/cap.lua#L86), `:172-179`). No behavioural tests exist, only a string check ([test_onionops.py:312](../../ops/tests/test_onionops.py#L312)). New, separate root causes: M-1 and L-8. |
| N2 | High | **FIXED** | `update-fronts` keeps dropped fronts unless they were re-keyed *and* their instance address changed, and refuses an empty config ([balancer/ops_helper.py:173-193](../../poc/balancer/ops_helper.py#L173)). Registering N of M fronts works, and only re-keyed fronts are cleared ([fleet.py:567-597](../../ops/onionops/fleet.py#L567), `:626`). Residual: L-7. |
| N3 | High | **FIXED** | The move rotates health keys onto the target balancer ([cli.py:280-283](../../ops/onionops/cli.py#L280), [fleet.py:491-531](../../ops/onionops/fleet.py#L491)). Each front's single `balancer.auth` is overwritten and Tor-admin reloaded ([front/ops_helper.py:128-138](../../poc/front/ops_helper.py#L128)). Enrollment fails closed (`fleet.py:858-863`), and `status` shows guard health reachability (`:318-325`). Residual: M-3. |
| N4 | High | **PARTIAL** | Identity statements are fixed: the vault derives the addresses itself (`--derive`, [vault.py:370-373](../../poc/operator/vault/vault.py#L370); [qubes.py:86-95](../../ops/onionops/qubes.py#L86)). Content signing is now `ask`, but blog-admin still supplies the tar and the approval isn't tied to the content. Residual: M-4. |
| N5 | Medium | **FIXED** | PoW defaults to off everywhere: [reconcile.py:47](../../ops/onionops/reconcile.py#L47) and `:203`, `fleet.example.json`, [poc/compose.yaml:41](../../poc/compose.yaml#L41), [poc-live/compose.yaml:25](../../poc-live/compose.yaml#L25), and the kit's `front.env` ([bootstrap.py:120](../../ops/onionops/bootstrap.py#L120)). The code-level fallback is still `"1"` (Info). |
| N6 | Medium | **FIXED** | `caphtml.lua` now uses `crypto.blockcookies`, which is the canonical-token `safe_set` ([caphtml.lua:17,27,91](../../poc/front/nginx/endgame/resty/caphtml.lua#L17)). |
| N7 | Medium | **FIXED** (Info residual) | Role packages and upgrades go to `tor+http` onion mirrors through `127.0.0.1:9055`, restricted to `_apt` and root ([bootstrap.py:62](../../ops/onionops/bootstrap.py#L62), `:1030-1066`). Only `tor`, `apt-transport-tor`, `chrony`, `nftables`, `sudo` and `ca-certificates` are still fetched over the clearnet before lockdown (`:1019-1020`). |
| N8 | Medium | **FIXED** (the leak) | NTP and NTS are allowed only for `_chrony` (`bootstrap.py:66-68`). New side effect: time sync breaks (L-4). |
| N9 | Medium | **PARTIAL** | Fixed parts: the latch is set first, the new master address goes in via validated stdin, the promote result is checked ([cli.py:262-292](../../ops/onionops/cli.py#L262)), and Tails key files must be encrypted, fresh and field-checked ([transport.py:743-816](../../ops/onionops/transport.py#L743)). Still missing: the move can't be safely retried, and the Tails statement signature isn't verified (L-3); other commands ignore the latch (M-3). |
| N10 | Medium | **FIXED** | `live-net` is `internal` ([poc-live/compose.yaml:192-194](../../poc-live/compose.yaml#L192)). The gateway forwards only to bridge endpoints ([bridge_gw.py:25-45](../../poc-live/bridge_gw.py#L25)), and there's a clearnet test ([verify_live.py:58-77](../../poc-live/verify_live.py#L58)). The test is narrow (L-10). |
| N11 | Medium | **FIXED** | Bandguards is on for fronts, balancer and poc-live, with the narrow patch ([patch_bandguards.py:24-40](../../poc/front/patch_bandguards.py#L24); `Dockerfile:39-41`; `bootstrap.py:1370-1373`, `:1413-1415`), plus a unit test ([test_onionops.py:244-295](../../ops/tests/test_onionops.py#L244)). Residual: L-2. |
| N12 | Medium | **FIXED** | Malformed or duplicate cookies are killed in the rewrite phase (`site.conf:359-367`). Only canonical cookies that fail to decrypt are re-queued (`cap.lua:216-222`, `:273-277`). `queue.html` is cached (`site.conf:68`). |
| N13 | Medium | **FIXED** | The Tor cookie isn't group-readable ([torrc-public.tmpl:12](../../poc/front/torrc-public.tmpl#L12); `bootstrap.py:162`). The proxy accepts only `CLOSECIRCUIT`, on a socket owned root:www-data with mode 0660 ([tor_close_proxy.py:24,88-95](../../poc/front/tor_close_proxy.py#L24)). Residual: L-1. |
| N14 | Medium | **FIXED** (logs) | nginx logs at `error` level and rate-limit rejections log at `info` ([nginx.conf:5](../../poc/front/nginx/endgame/nginx.conf#L5); `site.conf:284-285`). `/run/onion/*.log` files are truncated at 4 MB ([endgame_helper.py:116-127](../../poc/front/endgame_helper.py#L116)). New tmpfs-exhaustion path: M-2. |
| N15 | Medium | **PARTIAL** | Fixed parts: the docs now correctly say `watch` doesn't auto-latch ([DEPLOYMENT.md:176](../../docs/DEPLOYMENT.md#L176)). Bootstrap SSH requires a pinned host key (`fleet.py:712-716`, `:937-954`). The onion sshd has its own host key ([front sshd_config:5](../../poc/front/sshd_config#L5)). Still missing: the Whonix/onion-grater path probably doesn't work, and `replace-front --bootstrap-ssh` is broken (L-9). |
| N16 | Low | **FIXED** | `RAND_bytes` return is checked ([random.lua:40](../../poc/endgame/vendor-lua/resty/random.lua#L40)), seeding errors out on failure (`:50-54`), and `cap.lua:49-53` fails closed. |
| N17 | Low | **FIXED** | Name (`fleet.py:699-701`), `balancer_auth` (`:855`) and `master_addr` (`:913-915`) are validated. Directory-cache seeding no longer follows symlinks ([provision_live.py:273-295](../../poc-live/provision_live.py#L273)). |
| N18 | Low | **FIXED** | `verify` requires `MANIFEST.txt.asc`, flags extra files, and checks serial, valid-until and current address (`fleet.py:1024-1089`). `verify-endgame` requires a signature unless `--allow-unsigned` ([verify_endgame.py:144-149](../../ops/onionops/verify_endgame.py#L144)). |
| N19 | Low | **PARTIAL** | Fixed parts: `down --all` uses `-v` (`cli.py:198`), and `verify_live` now checks the queue → captcha flow. Still missing: `balancer-b` is never enrolled, and nothing checks that vanguards or bandguards are running (L-10). |
| N20 | Low | **PARTIAL** | Lockdown accepts all of 127/8 (`bootstrap.py:1258-1261`). There is still no cloud-init size check (L-11). |
| N21 | Low | **FIXED** | All four items are corrected (ARCHITECTURE.md lines 93, 150, 256; DEPLOYMENT.md:184). New inaccuracies are listed in L-12. |
| H1 | High | **PARTIAL** | Fixed parts: the health onion key is now per-boot on tmpfs ([torrc-admin.tmpl:16-18](../../poc/front/torrc-admin.tmpl#L16); `bootstrap.py:193-195`), and the balancer now runs its own fork and disjoint-set checks. Still missing: fronts' self-reports still whitelist intro points ([introcheck.py:180-213](../../poc/lib/pocblog/introcheck.py#L180)), the new checks can be bypassed, and there is no s5 Part C. The new checks also produce false positives (H-1). Residual: M-5. |
| H12 | High | **FIXED** | Root login is off, `AllowUsers` and `ForceCommand` are set ([balancer sshd_config:10-25](../../poc/balancer/sshd_config#L10)), and the sudo-wrapped helpers use exact-match allowlists. Only `SSH_ORIGINAL_COMMAND` is passed through sudo (`bootstrap.py:1091-1100`). The transport sends fixed command verbs only ([transport.py:599-615](../../ops/onionops/transport.py#L599)). No remote Python execution remains. |
| M1 | Medium | **PARTIAL** | Fixed parts: unreachable health now means KEEP (`introcheck.py:197-201`), and the heuristic drop has a floor ([guard.py:384-397](../../poc/balancer/guard.py#L384)). Still missing: the new fork and anomaly drops have no floor and fire under flood (H-1), and a stale but reachable `/status` still drives drops (M-2). |

## 2. Detailed findings

### Critical
None. C2 is excluded per your instruction.

### High

**H-1. The guard's new H1 checks permanently drop healthy fronts after normal Tor behaviour, with no floor, so the fleet drains**

- **Where:**
  - One revision-counter regression drops a front immediately with `DROP_DESCRIPTOR_FORK`; nothing requires it to persist ([introcheck.py:150-152](../../poc/lib/pocblog/introcheck.py#L150)).
  - When the whole intro-point set is replaced, the baseline is never advanced (`:159-176`). Any legitimate full replacement therefore becomes `DROP_INTRO_ANOMALY` after 2 cycles (`GUARD_PERSIST_CHECKS=2`, [thresholds.py:17](../../poc/lib/pocblog/thresholds.py#L17)).
  - The minimum-fronts floor applies only to `DROP_UNREPORTED_INTRO_POINTS` ([guard.py:384-397](../../poc/balancer/guard.py#L384)).
  - The instance key survives Tor restarts: `HiddenServiceDir /run/onion/instance` plus `Restart=always` ([bootstrap.py:166](../../ops/onionops/bootstrap.py#L166), `:575`).
  - The tests encode the harmless restart pattern as a hijack ([test_introcheck.py:194-211](../../poc/lib/tests/test_introcheck.py#L194)).
- **What I verified** by running `DropDecider`:
  - Revision 2000, then 1500, same blinded key, honest health: `DROP_DESCRIPTOR_FORK` on the second observation.
  - A Tor restart (`{a,b,c}` → `{x,y,z}`, rising revision, honest health): `DROP_INTRO_ANOMALY` on the third observation.
  - The same with `health=None` (i.e. under flood): still dropped.
- **Scenarios:**
  - **Stale HSDir copy.** HSFETCH asks one responsible HSDir per call, so consecutive guard cycles hit different HSDirs. Any HSDir that missed the latest upload (a failed upload, or a hash-ring shift between consensuses) serves a lower revision counter. Result: an immediate, permanent drop.
  - **Tor restart.** Any `tor-public` crash, OOM kill or manual restart under flood, or an attacker exhausting the intro points' introduction limit, gives an all-new intro set. Result: a drop after 2 minutes.
  - **Effect.** Each drop lasts until the operator re-keys the front. With no floor, the fleet drains to one front; the last front stays only because rendering is skipped when no instances remain (`guard.py:424-437`). A flooding attacker can use the guard to amplify their attack.
- **Fix:**
  - Apply the minimum-active floor to every drop that isn't a self-reported mismatch; at the floor, alert only.
  - Fork: only drop when the lower-revision descriptor contains intro points never seen in any higher-revision one, seen at least twice. Ignore a stale copy whose intro set was already seen.
  - Anomaly: advance the baseline when a fresh, reachable `/status` reports the new set, or when the replacement stays stable for N cycles without oscillating. Default to alert, not drop.
  - Persist the decider state across restarts.
  - Add tests for a Tor restart, a stale HSDir and flood-driven rotation.

### Medium

**M-1. An unauthenticated attacker can fill the `blocked_cookies` dict, which revives captcha minting (N1) and ban bypass for 12 h**

- **Where:**
  - `/kill` and the rate-limit handler (`@ratelimit`) ban the token of *any* canonical cookie without decrypting it ([site.conf:304-316](../../poc/front/nginx/endgame/site.conf#L304), `:337-343`), with a 12 h TTL (`:308`, `:342`).
  - `/kill` has no `limit_req`, and each circuit allows 10 concurrent streams.
  - Free queue cookies are also banned on POST ([cap.lua:279-280](../../poc/front/nginx/endgame/lua/cap.lua#L279)).
  - The dict is 128 MB and non-evicting ([nginx.conf:21](../../poc/front/nginx/endgame/nginx.conf#L21)); when it is full, `safe_set` fails (`cap.lua:93-96`, which also logs ERR per attempt).
- **Scenario:**
  - The attacker sends /kill requests with random 64-character canonical `dcap` values. Roughly 10^5–10^6 requests (tens of minutes at the intro-DoS cap) fill the dict.
  - After that, one-time consumption of a solved challenge (`cap.lua:335`) silently does nothing, so the attacker can mint about 490 solved 12-hour cookies per solve.
  - Bans of rate-limited solved cookies also fail (`site.conf:308`).
  - The 120 s queue-cookie anti-replay and the 3-attempt limit fail open (`caphtml.lua:27,91`).
  - The effect lasts 12 h after the attack stops.
- **Fix:**
  - Only insert a ban for tokens that pass AES-GCM decryption; for junk, just kill the circuit.
  - Set the TTL to the cookie's remaining validity (about 80 s or less for queue/captcha cookies).
  - Consume challenges with `safe_add` (this also fixes L-8).
  - Fail closed (refuse new solves) when `free_space()` is low.

**M-2. Any visitor can fill the front's 256 MB `/run/onion` tmpfs, which stops selfcheck and gets the front dropped via a stale `/status`**

- **Where:**
  - nginx allows 1 MB request bodies with a 128 KB in-memory buffer, so larger bodies spill to `/run/onion/nginx-tmp` ([nginx.conf:27-30](../../poc/front/nginx/endgame/nginx.conf#L27)).
  - The captcha POST reads the body for any valid captcha (`cap_not_solved`) cookie (`cap.lua:297`). The circuit binding is checked only *after* that (`cap.lua:327-331`), so one free cookie works on every circuit, for about 490 requests per minute.
  - Selfcheck's write isn't guarded ([selfcheck.py:330](../../poc/front/selfcheck.py#L330)). `checked_at` is passed through ([health.py:70](../../poc/front/health.py#L70)) but the guard ignores it (`guard.py:359-371`).
- **Scenario:**
  - Do GET, wait, GET once to get a captcha cookie (no solve needed).
  - On about 30 circuits × 10 streams, POST about 1 MB each and trickle the last bytes (`client_body_timeout` allows 20 s between reads). 256 MB fills.
  - Selfcheck then crash-loops on "disk full", captcha rotation stops, and `/status` keeps serving a frozen intro set.
  - At the next intro rotation (which the attacker can force by flooding), the guard drops the front with `DROP_UNREPORTED_INTRO_POINTS`, down to the floor.
  - On PoC and poc-live the tmpfs has no size limit, so this ends in an OOM kill instead.
- **Fix:**
  - Set `client_max_body_size` and `client_body_buffer_size` to about 2 KB (captcha answers are tiny, and this keeps bodies in memory).
  - Check the circuit and body length before `read_body`.
  - In the guard, treat `checked_at` older than about 3 selfcheck intervals as unreachable.
  - Make selfcheck catch `OSError` and report `unknown`.

**M-3. The `compromised` latch only blocks `reboot-balancer`; every other command can hand the seized balancer fresh health keys**

- **Where:**
  - Only `reboot_balancer` checks the latch ([fleet.py:647-649](../../ops/onionops/fleet.py#L647)).
  - `register_fronts`, `rotate_health_auth`, `enroll`, `apply` ([reconcile.py:436-443](../../ops/onionops/reconcile.py#L436)), `upgrade` and `drill 1` all target `active_balancer`.
  - The move updates `active_balancer` only at the very end ([cli.py:298-305](../../ops/onionops/cli.py#L298)).
- **Scenario:**
  - A move fails after latching, e.g. a front re-key times out (`fleet.py:586-588`) or the publish fails.
  - The operator then runs `register-fronts`, `upgrade` or `replace-front --rekey-only`.
  - Every front's new instance and health onions are sent to the seized machine (`update-fronts` / `gen-health-auth`).
  - Whatever public keys it returns are installed as each front's only `balancer.auth`.
  - The attacker regains `/status` on every front and can flood the instances directly. The same happens after `watch --auto-latch`.
- **Fix:**
  - Add one shared check that refuses balancer operations while latched, except toward a move target recorded in `state/move_target` at the start of the move.
  - Make the move resumable (L-3).

**M-4. N4 remainder: a compromised blog-admin can still get its own content signed during any publish the operator approves**

- **Where:**
  - `SignBundle` is `ask`, but the dom0 prompt shows only `version-sde` ([qubes.py:37](../../ops/onionops/qubes.py#L37)).
  - Admin pipes the build output to the sign qube ([fleet.py:444-449](../../ops/onionops/fleet.py#L444)).
  - The sign-qube confirmation appears only if a display and zenity exist, and it shows a SHA-256 that has no trusted reference to compare against (`qubes.py:123-127`).
  - `BuildWriteFile`'s path is inside the stdin JSON, invisible to dom0, and `static/keys/` is allowed (`qubes.py:36`, `:147-163`).
- **Scenario:**
  - The operator approves `SignBundle+N-sde`; admin pipes in its own tar. All fronts accept the signed HTML or JS.
  - During a move, an approved `BuildWriteFile` can write `static/keys/identity.asc` instead of the statement.
- **Fix:**
  - Have blog-sign pull the tar directly from blog-build, so admin never handles it.
  - Make the in-qube confirmation mandatory, showing version, file count and a diff against the previous manifest.
  - Put the `BuildWriteFile` path in the qrexec argument (so dom0 shows it) and allow exact paths only.

**M-5. H1 remainder: a clone of a seized front is never detected**

- **Where:** Front-reported intro points still whitelist ([introcheck.py:180-213](../../poc/lib/pocblog/introcheck.py#L180)). There is no s5 Part C scenario.
- **What I verified:** a clone that rotates one intro point per cycle, with a spoofed `/status`, gets KEEP on every cycle.
- **Scenario:** a live seizure gives the attacker the instance key and the per-boot health key from RAM. The clone keeps a rising revision counter, rotates gradually, and serves the attacker's content indefinitely. `status` shows healthy.
- **Fix:** bound how long a clone can live by re-keying every front on a schedule (e.g. daily `register-fronts --rekey`). Alert rather than drop on anomalies. Add s5 Part C and document the limit.

**M-6. `apply` policy sync silently does nothing**

- **Where:**
  - The helper writes `/etc/onionblog/front/front.env` ([front/ops_helper.py:180-182](../../poc/front/ops_helper.py#L180)).
  - The units and the kit use `/etc/onionblog/front.env` (`bootstrap.py:560`, `:695`, `:1116-1117`).
  - `apply` swallows errors and reports success anyway ([reconcile.py:422-427](../../ops/onionops/reconcile.py#L422)).
  - Nothing restarts Tor afterwards, and `SLOT_SECONDS` is dropped.
- **Scenario:** under attack, the operator sets `pow_queue: true` and runs `apply`. The output lists the fronts as synced, but PoW is never enabled. The same applies to disabling any defence.
- **Fix:**
  - Write to the correct path and merge rather than overwrite.
  - Restart `onion-prepare` and `onion-tor-public` (which needs a re-register), or report "pending reboot".
  - Surface errors, and show the effective policy in `status`.

### Low

- **L-1. Close-proxy robustness** ([tor_close_proxy.py:99-105](../../poc/front/tor_close_proxy.py#L99), `:38-41`).
  - It starts an unbounded thread per connection, and a `RuntimeError` from `Thread.start()` isn't caught, so the proxy exits.
  - When file descriptors run out, `accept()` fails immediately and the loop spins the CPU.
  - Each kill opens a new TCP control connection and sends the raw cookie with `AUTHENTICATE`.
  - Practical impact is limited because nginx caps concurrent kill timers.
  - Fix: use a bounded worker pool, catch exceptions, and use SAFECOOKIE or a 0600 `ControlSocket` with one persistent connection.
- **L-2. The bandguards exemption covers the circuit's whole life, not just the transition.** `old_hs_state` stays `HSSR_CONNECTING` after the purpose change ([bandguards.py:332-335](../../poc/front/vanguards/upstream/src/vanguards/bandguards.py#L332)). Every joined rendezvous circuit therefore tolerates 1 dropped cell at any time, logged only at INFO. Fix: exempt only the first cell right after `HSSR_JOINED`, and log at NOTICE.
- **L-3. Retrying a move isn't safe** ([cli.py:266-296](../../ops/onionops/cli.py#L266)).
  - If a retry follows a failure between promote and the inventory update, promote runs again: it archives the live address as compromised and moves to a third address.
  - The Tails statement is never checked with `gpgv` (`transport.py:782-816`).
  - Fix: record the move's phase in a state file, skip promote if it already happened, and verify the statement with `gpgv`.
- **L-4. Time sync dies after lockdown.** The firewall drops DNS for `systemd-resolve` and `_chrony` ([bootstrap.py:59-69](../../ops/onionops/bootstrap.py#L59)), and the NTS servers are given as hostnames (`:1023-1027`). After a reboot chrony can't resolve them. Debian's unauthenticated default pool is also still configured. Fix: pin NTS server IPs (or allow DNS only for the resolver) and remove the default pool.
- **L-5. Log truncation follows symlinks as root** ([endgame_helper.py:119-127](../../poc/front/endgame_helper.py#L119)). It checks for a symlink, then opens with `r+b` and truncates. `/run/onion` is 1775 and owned by group debian-tor, so the kernel's symlink protection doesn't apply. A compromised debian-tor can make root truncate any file over 4 MB. Fix: open with `O_NOFOLLOW`, `ftruncate` the descriptor, and check the owner.
- **L-6. No uniqueness check on instance or health onions across fronts** ([balancer/ops_helper.py:158-171](../../poc/balancer/ops_helper.py#L158), `:263-272`). A compromised front that reports another front's health hostname creates duplicate `ClientOnionAuthDir` entries, which can blind the guard to that other front. Fix: reject duplicates.
- **L-7. A corrupt `dropped.json` fails open** (`balancer/ops_helper.py:53-61` and `:191-193`; `guard.py:283-287` and `:413-414`). A parse error becomes `[]`, and the file is then rewritten without the earlier drops. Corruption is unlikely because writes are atomic. Fix: abort on a parse error.
- **L-8. One-time captcha consumption is check-then-set** (`cap.lua:172-179` vs `:335`). Up to 10 concurrent correct POSTs on one circuit each mint a 12-hour solved cookie. Fix: consume with `safe_add`.
- **L-9. The Whonix path and `replace-front` bootstrap are probably broken.**
  - The onion-grater profile matches `hosts: blog-admin` (onion-grater matches client IPs) and uses an `apparmor-profile` key ([qubes.py:199-223](../../ops/onionops/qubes.py#L199)).
  - stem's event subscription sends `GETINFO version`, which the profile doesn't allow. `status` and `watch` will probably fail, giving constant LOSS alerts.
  - Client-auth keys must go into the shared sys-whonix, so any other Whonix workstation can reach the admin onions (SSH keys are still required).
  - The example `tor_control_host` includes a port ([DEPLOYMENT.md:44](../../docs/DEPLOYMENT.md#L44)).
  - `replace-front --bootstrap-ssh` never passes the host key, so it is always refused (`cli.py:610-617`).
  - Fix: use a dedicated gateway for blog-admin, an IP-based profile, test it on Qubes-Whonix, and pass `--bootstrap-host-key` through.
- **L-10. poc-live remainders.**
  - The egress test covers only TCP to 1.1.1.1:443 from front1: no DNS (Docker's embedded resolver on Docker <26, CVE-2024-29018), no UDP, no IPv6, no other containers ([verify_live.py:58-77](../../poc-live/verify_live.py#L58)).
  - Nothing checks that vanguards or bandguards are running.
  - `balancer-b` is never enrolled, so `--mode live move-address` fails after it has already set the latch.
- **L-11. No cloud-init size check** ([cloudinit.py:47-106](../../ops/onionops/cloudinit.py#L47)). The embedded front kit is far beyond common 16–64 KB user-data limits.
- **L-12. Doc inaccuracies.**
  - [ARCHITECTURE.md:232-236](../../docs/ARCHITECTURE.md#L232) says fronts are never dropped during DDoS; H-1 shows they are.
  - ARCHITECTURE.md:149 gives the PoC `/run/onion` as 256 MB; the compose file sets no size.
  - DEPLOYMENT.md:166 says `upgrade` reboots "if reboot-required"; it always re-keys.
  - DEPLOYMENT.md:43 says the onion-grater profile "allows ONLY…" (see L-9).
  - ops/README.md:33 says `apply` syncs `front.env` (see M-6).
  - The docstring at bootstrap.py:12 about patching `random.token` is stale.

### Info

- `verify` trusts each front's own manifest over SSH ([fleet.py:980-989](../../ops/onionops/fleet.py#L980)); it never fetches the site the way a reader would through the master onion.
- The code still falls back to `POW_QUEUE` = `"1"` if `front.env` is missing (`entrypoint.py:295`, `bootstrap.py:429`).
- `bridges-internal.conf` is mode 0644 in every live-net container. It exposes bridge fingerprints and obfs4 certs, but not IPs ([bridge_gw.py:104-107](../../poc-live/bridge_gw.py#L104)).
- The admin Tor instance carries both the onion services and apt client traffic (`bootstrap.py:182-183`).
- Guard state is in memory only, so a rogue that is already present when the guard restarts becomes the new baseline.
- The status and manifest scripts at `fleet.py:114-230` are dead code.
- `reload-ob` reports "inactive" without an error when onionbalance's start conditions aren't met.
- `.gitignore` now exists. The nested `poc/front/vanguards/upstream/.git` would be added as an embedded repo.

## 3. Severity tally

- Critical: 0
- High: 1
- Medium: 6
- Low: 12
- Verdict: **FAIL**
  - High: H-1 (false-positive permanent front drops with no floor).
  - Medium: M-1 (ban-dict exhaustion), M-2 (tmpfs exhaustion through request bodies), M-3 (latch ignored outside reboot), M-4 (N4 content-signing remainder), M-5 (H1 remainder: undetectable seized-front clone), M-6 (`apply` policy no-op).
