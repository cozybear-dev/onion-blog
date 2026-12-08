# Opus 5.5 (`xhigh`) Security & Architecture Re-Audit — Cycle 5

**Verdict: FAIL.** There are 0 Critical, 0 High, 2 Medium, 3 Low and 6 Info findings. C2 is excluded as instructed.

Every Cycle-4 finding is fixed except Low-1, which is partly fixed. Both Mediums are newly identified, but the code is not new. Each is a place where a root process still trusts something that `debian-tor` can write to, and the N-2 sweep missed both:
- **C5-M1:** the boot-time `prepare.py` follows a symlink planted by `debian-tor`.
- **C5-M2:** the balancer's `ensure-config` trusts a `config.yaml` that `debian-tor` can create.

| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | none (C2 excluded) |
| High | 0 | none |
| Medium | 2 | C5-M1, C5-M2 |
| Low | 3 | C5-L1 (leftover of Low-1), C5-L2, C5-L3 |
| Info | 6 | C5-I1 to C5-I6 |

**How I ran this:**
- Read-only. Afterwards `find . -newer <start marker>` found no changed repo files, and `git status --porcelain` was identical before and after.
- Nothing was staged or committed, no Docker containers were touched, and I did not read `bridges.conf` or any bridge material.
- I ran simulations in `/tmp/audit5` with `python3 -I -B`.
- `test_introcheck.py` passes 20/20 through a pytest stub.
- `ops/tests/test_onionops.py` passes 22/22 (unittest, no bytecode written).

## 1. Verification matrix

| ID | Status | Evidence |
|---|---|---|
| **N-1** | **FIXED** | `own_intro_points` is read before `recent_intro_points`, the cap is 64, and duplicates are removed ([introcheck.py:183](../../poc/lib/pocblog/introcheck.py#L183), `:255-278`). `known_ordered()` returns newest first (`:36-41`), and selfcheck sends it ([selfcheck.py:361](../../poc/front/selfcheck.py#L361), `:397`). There is a test ([test_introcheck.py:311](../../poc/lib/tests/test_introcheck.py#L311)). |
| **N-2(a)** | **FIXED** | `_write_health_auth` opens `/run/onion`, then `health-onion`, then `authorized_clients`, each with `O_DIRECTORY\|O_NOFOLLOW`, and checks `st_uid` at each step ([front/ops_helper.py:195-244](../../poc/front/ops_helper.py#L195)). `_atomic_write_in_dir_fd` uses `O_EXCL\|O_NOFOLLOW` with `fchown`/`fchmod` (`:59-84`). |
| **N-2(b)** | **FIXED** | `_atomic_write_bytes` now calls `fchown`/`fchmod` on the descriptor and closes it on error ([balancer/ops_helper.py:32-56](../../poc/balancer/ops_helper.py#L32)). The directory is opened with `O_NOFOLLOW` and its `st_uid` checked (`:59-83`). Writes and removals go through the directory descriptor (`:86-111`, `:336-397`). The front's `_atomic_write` is fixed the same way (`front/ops_helper.py:32-56`). |
| **N-2(c)** | **FIXED** | `_atomic_write_run_file` creates a random-named temp file with `O_EXCL\|O_NOFOLLOW` and renames it within the directory descriptor ([bootstrap.py:410-445](../../ops/onionops/bootstrap.py#L410)). It is used for `torrc-public` and `torrc-admin` (`:473`, `:574-579`). |
| N-2: SSH host key | **FIXED** | The key now lives in root-owned `/var/lib/poc/ssh/`: `bootstrap.py:246-249`, `:314-356`, `:603-604`, `:655-664`. Also updated in both `sshd_config:5` files, both entrypoints, `provision.py:301,321`, `move_address.py:239,257`, `provision_live.py:138,158` and `install.sh` (`:1357`, `:1366`). The legacy key is only migrated if it is a regular file, not a symlink, and owned by root. |
| N-2: `chown_tree` | **PARTIAL** | It now uses `O_NOFOLLOW` with `fchown`/`fchmod` (`bootstrap.py:269-303`, `:620-652`). However, a FIFO makes it hang at boot (**C5-L2**), and the `ensure_dir` call next to it still follows symlinks (**C5-M1**). |
| N-2 tests | Passing, but thin | `test_c4_n2_*` ([test_onionops.py:556-649](../../ops/tests/test_onionops.py#L556)) tests the helpers' behaviour. For `prepare.py` it only checks that certain strings are present, so it does not catch C5-M1 or C5-L2. |
| **Low-1** | **PARTIAL** (→ C5-L1) | Selfcheck: when `own_state_after is None` it reports `unknown` and leaves the streak unchanged (`selfcheck.py:365-391`). Guard: it fetches the published descriptor first, recording `fetch_ts`, then fetches health ([guard.py:416-420](../../poc/balancer/guard.py#L416)). The decider gates on `unknown_since_ts` (`introcheck.py:385-401`). Remaining gap: the guard still counts `selfcheck: "unknown"` snapshots as evidence. |
| **Low-2** | **FIXED** (leftover in C5-I1) | Status now includes `effective_*` values read from `torrc-public` (`front/ops_helper.py:166-175`). `--render-only` always runs, and the torrc is compared before and after (`:321-349`). |
| **Low-3** | **FIXED** | Tails mode refuses USB copies of `identity.*` and `content.*` that are not pinned ([transport.py:761-774](../../ops/onionops/transport.py#L761), `:839-851`). Statement `gpgv` checks use the pinned keyring (`:802-823`). `verify_integrity` uses the pinned keys (`fleet.py:902-903`). `tails/pin-keys.sh` exists ([qubes.py:446-474](../../ops/onionops/qubes.py#L446)) and is documented in `DEPLOYMENT.md:48`. There is a test (`test_onionops.py:651-687`). |
| I-1 | **FIXED** | Request paths use `flush_expired(128)` (`site.conf:188`, `:203`, `:225`). The full `flush_expired(0)` sweep only runs on the worker-0 timer (`:449`). |
| I-2 | **FIXED** | The 1 h ban cap is documented (`ARCHITECTURE.md:163`, `:167`). One text error remains (C5-I3). |
| I-4 | **FIXED** (abort only) | `install.sh` aborts when `_nts_pinned -eq 0` (`bootstrap.py:1180-1191`). The pins are still never refreshed (C5-I4). |
| I-5 | **FIXED** | `overloaded_drops` is counted and logged, and the client gets a 503 reply ([tor_close_proxy.py:182-206](../../poc/front/tor_close_proxy.py#L182)). |
| I-6 | **FIXED** | `ops/README.md:33` now says `apply` reloads tor-public with SIGHUP. |

Cycle-4 I-3 was not in scope. Whether SIGHUP pushes IntroDoS or PoW changes to intro points that are already established is still unverified.

## 2. New findings

### Medium

**C5-M1. At boot, `prepare.py` follows a symlink in `admin-onion/authorized_clients`, so root hands an arbitrary directory to `debian-tor` (front and balancer)**

- **Where:**
  - The `ensure_dir` definition is at [bootstrap.py:256-259](../../ops/onionops/bootstrap.py#L256). It runs `mkdir(exist_ok=True)`, then a path-based `os.chown`, then `os.chmod`.
  - The front calls it in the loop at `:539-540`; the balancer copy is at `:607-610` and `:674-675`.
  - The same pattern is in the PoC entrypoints: [front/entrypoint.py:322](../../poc/front/entrypoint.py#L322) and [balancer/entrypoint.py:145](../../poc/balancer/entrypoint.py#L145).
- **Mechanism:**
  1. `/var/lib/poc/admin-onion` is persistent, owned by `debian-tor`, mode 0700.
  2. A compromised Tor process replaces `authorized_clients` with a symlink, for example to `/usr/local/sbin` or `/opt/front`. On the balancer it could point at `/opt/balancer` or `/run/ob`.
  3. On the next boot, `prepare.py` runs as root before any Tor process starts. `mkdir(exist_ok=True)` succeeds because `is_dir()` follows the link. `os.chown` and `os.chmod` then follow it too, so the target becomes `debian-tor:debian-tor` with mode 0700.
  4. Once Tor is compromised again (the same remote bug), it replaces `/usr/local/sbin/onion-ops-helper`. That gives root on the next `sudo -n` call from the admin's `ops` SSH session, which `register_fronts` makes daily. Replacing `prepare.py` instead gives root at the next boot.
  5. On the balancer, this is root and therefore `master.key`.
- **Evidence:** I ran the generated `_FRONT_PREPARE_PY` functions in `/tmp`. The symlink target's mode went from 0755 to 0700.
- **Severity:** Medium, on the same terms as N-2. It needs code execution as `debian-tor` both before and after a reboot. In return it gives root that persists across re-keys, and on the balancer it exposes `master.key`.
- **Fix:**
  - Open `PERSIST` and then `admin-onion` with `O_DIRECTORY|O_NOFOLLOW` and check `st_uid`.
  - Run `os.mkdir("authorized_clients", dir_fd=…)`, open it with `O_NOFOLLOW` (fail closed on `ELOOP`), then call `fchown`/`fchmod`.
  - Alternatively, `lstat` the path and refuse anything that is not a real directory.
  - Apply this to all four copies.
  - Add a behavioural test that execs the generated `prepare.py` against a planted symlink.

**C5-M2. The balancer's `ensure-config` keeps any existing `/run/ob/config.yaml`, which a compromised balancer Tor can plant after a reboot. Onionbalance then signs the attacker's intro points with the master key.**

- **Where:**
  - `if not cfg_path.is_file() …` at [balancer/ops_helper.py:292](../../poc/balancer/ops_helper.py#L292) (function spans `:289-308`).
  - `/run/ob` is mode 1775 `root:debian-tor` (`bootstrap.py:671`; fstab line at `:1160`).
  - `onionbalance.service` runs as root with `-c /run/ob/config.yaml` (`:979-997`).
  - Callers: `reboot_balancer` ([fleet.py:602-604](../../ops/onionops/fleet.py#L602)) and [reprovision_master.py:179-180](../../poc/runbooks/reprovision_master.py#L179).
- **Mechanism:**
  1. After a reboot, `/run/ob` starts empty.
  2. A compromised `ob-tor` process (user `debian-tor`) writes `config.yaml` listing onion instances the attacker controls. The sticky bit only prevents deleting other users' files, not creating new ones. One plausible way in: a Tor client bug reached through the guard's health fetches to fronts, which start at boot.
  3. The admin runs `push-master-key`, then `ensure-config`. `ensure-config` sees a file, skips rendering and prints `ok`.
  4. `reload-ob` then restarts Onionbalance as root. It publishes master descriptors signed with the real key, pointing at the attacker's intro points.
  5. The result is full impersonation of the site without ever reading the key.
  6. The file stays until the next guard drop or `update-fronts`. The H9 watcher (`fleet.py:1310-1326`) can flag it after 2 polls, but only if it is running.
- **Evidence:** I simulated it with the real helper. The result was `rc=0`, output `ok`, and the attacker's `config.yaml` was kept.
- **Fix:**
  - Make `ensure-config` always render from the root-owned `fronts.json`/`dropped.json` and atomically replace the file. It is idempotent.
  - At minimum, `lstat` the file and require `S_ISREG`, `st_uid == 0`, and content that matches what would be rendered.
  - Structural fix: move Tor's cookie into a subdirectory owned by `debian-tor` and make `/run/ob` (and `/run/onion`) 0755 `root:root`. That also removes C5-L3 and most of C5-I5.

### Low

- **C5-L1. Low-1 leftover: the guard counts `selfcheck: "unknown"` snapshots as negative evidence.**
  - When `own_state_after is None`, selfcheck still writes a fresh `checked_at` with stale own and recent lists (`selfcheck.py:393-399`).
  - `observe()` ignores the status (`introcheck.py:255-278`) and counts the snapshot (`:385-401`).
  - Simulated with a tor-public crash-loop and re-key: KEEP, KEEP, then `DROP_UNREPORTED_INTRO_POINTS`. The floor (`min_active_fronts`) still applies.
  - **Fix:** when `selfcheck != "ok"`, record the keys but handle section 2 as if health were `None`. Alternatively, have selfcheck keep the previous `checked_at` when the read fails. Add a test.
- **C5-L2. `chown_tree` can hang boot on a FIFO.**
  - `os.open(name, O_RDONLY|O_NOFOLLOW)` blocks on a FIFO. The call is at `bootstrap.py:292` and `:641`, `front/entrypoint.py:98` and `balancer/entrypoint.py:54`.
  - The prepare units are `Type=oneshot` with no `TimeoutStartSec`, so systemd never times them out (`:703-717`, `:898-911`).
  - A FIFO in `tor-public`, `tor-admin`, `admin-onion`, `tor-data` or `health-client-auth` therefore hangs boot. Tor and sshd never start, and the admin path is dead until someone uses the provider console.
  - Simulated: it blocked at line 74 of the generated `prepare.py`.
  - Rated Low because `debian-tor` can already cause persistent disruption, for example by deleting the admin-onion key.
  - **Fix:** open with `O_NONBLOCK|O_NOCTTY`, require `S_ISREG` and `st_nlink == 1`, and set `TimeoutStartSec=120` on both prepare units.
- **C5-L3. The root helpers choose between container and systemd behaviour by checking whether `supervisor.sock` exists in a tmpfs directory that `debian-tor` can write to.**
  - Front: `ops_helper.py:89,128,323,366,375`. Balancer: `:130,178,312,401,408`, plus `supervisord.pid` at `:433`.
  - A compromised Tor can create that file. Then `reboot` and `upgrade-tor` return 0 without doing anything (the front calls `supervisorctl` with a `/run/onion/supervisord.conf` the attacker can create). `set-policy` skips the render and reload. `status` reports services from a supervisor endpoint the attacker controls.
  - Since `debian-tor` also owns `instance/hostname`, the re-key check in `fleet.py:456-480` can be satisfied with a fake new address. The implant then survives "upgrade + reboot" while every step reports success.
  - Rated Low because a compromised tor-admin can already drop the `reboot` SSH stream (`reboot_machine` uses `check=False`) and freeze APT, since APT goes through its SOCKS port 9055.
  - **Fix:** decide the mode from a root-owned marker written by `install.sh`, or `lstat` the socket and require `S_ISSOCK` and `st_uid == 0`.

### Info

- **C5-I1 (Low-2 leftover):** if the render succeeds but `systemctl reload` fails, a retry sees no torrc change and never reloads. `effective_*` reports the rendered file, not what Tor has loaded (`front/ops_helper.py:333-349`, `:166-175`). Consider reading the live values with `GETCONF` on port 9051.
- **C5-I2:** at `introcheck.py:387-390`, `unknown_since_ts is None` is always true when `streak == 0`, so the first increment is never gated. Behaviour is acceptable because a drop still needs a snapshot taken after the fetch, but the comment says more than the code does.
- **C5-I3:** `ARCHITECTURE.md:167` says consumed nonces have a "5-minute TTL". The code caps them at 90 s (`site.conf:126-135`, `:213-218`).
- **C5-I4:** NTS host pins in `/etc/hosts` are never refreshed after install (`bootstrap.py:1179-1191`). If the IPs change, chrony loses time, which in turn breaks Tor.
- **C5-I5:** Two files that root creates at runtime in `/run/onion` are not pre-created: `nginx.pid` (`nginx.conf:4`) and `sshd.pid` (front `sshd_config:18`).
  - `fs.protected_symlinks` does not protect group-writable sticky directories (mode 1775). The race is only during boot.
  - Move them to `/run/nginx` and `/run/sshd`; the balancer already uses `/run/sshd`.
  - Also pin `fs.protected_hardlinks=1` explicitly. `chown_tree` depends on it for hard-link safety, and the kit's sysctl file only sets `protected_fifos=2` (`kept/sysctl.conf:30`).
- **C5-I6 (unverified, check on poc-live):** on the public network, Tor's 15-minute per-HSDir re-query limit for `HSFETCH` may make many guard and selfcheck cycles return `published=None`. That would weaken detection, though it never causes false drops. Check how often `published_intros=none` appears in the guard log.

The fixes most worth doing first are C5-M2 (always re-render in `ensure-config`, and make `/run/ob` and `/run/onion` root-only) and C5-M1 (create the nested directory through directory descriptors). Each closes a path from a compromised Tor process to root or to master-key misuse. Because this audit was read-only, I did not save this report into `poc/audit/`.
