# Opus 5.5 (`xhigh`) Security & Architecture Re-Audit — Cycle 6

**Verdict: FAIL.** The Cycle 5 fixes are in place, but one new Medium (C6-M1) means this cycle cannot pass.

## Severity summary

| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | none (C2 excluded) |
| High | 0 | none |
| **Medium** | **1** | **C6-M1** (new) |
| Low | 3 | C6-L1 (side effect of the C5-L1 fix), C6-L2 (side effect of the C5-M1 fix), C6-L3 (older issue, not confirmed on a real host) |
| Info | 4 new + 3 carried over | C6-I1 to C6-I4; C5-I1 (partly done), C5-I4, C5-I6 |

## Verification matrix

| ID | Status | Evidence |
|---|---|---|
| **C5-M1** | **FIXED** (side effect -> C6-L2) | `ensure_dir` opens each path component from `/` with `mkdir(dir_fd)` and `O_DIRECTORY\|O_NOFOLLOW`, then calls `fchown`/`fchmod` on the final descriptor across all 4 copies. Behavioural test passes. |
| **C5-M2** | **FIXED** (residual -> C6-I1) | `_cmd_ensure_config` always re-renders; `/run/onion` and `/run/ob` are `0755 root:root`; cookies moved to `tor-auth/` (`0700 debian-tor`); `tor_close_proxy` uses `O_NOFOLLOW\|O_NONBLOCK\|O_NOCTTY` + `S_ISREG` + size 32. |
| **C5-L1** | **FIXED, but over-broad** (-> C6-L1) | `health_verified` ignores all `selfcheck == "unknown"` including HSFETCH failures when `own_state_after` was read cleanly. |
| **C5-L2** | **FIXED** | All 4 `chown_tree` copies use `O_NOFOLLOW\|O_NONBLOCK\|O_NOCTTY` + `S_ISREG` + `st_nlink == 1`; `TimeoutStartSec=120` set on both prepare units. |
| **C5-L3** | **FIXED** | `_is_container_mode()` checks `/etc/onionblog/systemd-mode`, then `lstat` requiring `S_ISSOCK` and `st_uid == 0`; `supervisord.pid` checks `S_ISREG` and `st_uid == 0`. |
| C5-I1 | PARTIAL | `set-policy` always reloads `tor-public`; `effective_*` still reads rendered file rather than `GETCONF`. |
| C5-I2 | FIXED | Comment clarified at `introcheck.py:384-386`. |
| C5-I3 | FIXED | `ARCHITECTURE.md:167` updated to 90-second TTL. |
| C5-I5 | FIXED | `/run/nginx/nginx.pid`, `/run/sshd/sshd.pid`, `fs.protected_hardlinks = 1` & `fs.protected_symlinks = 1` appended in generated `99-onion-hardening.conf` while keeping `kept/sysctl.conf` audit-clean. |

## New findings

### Medium

- **C6-M1:** Root `selfcheck.py` (`:282-286`), `health.py` (`:53-57`), `endgame_helper.py` (`:52-59`), and `front/ops_helper.py` (`:124-127`, `:411-422`) follow a symlink planted at `/run/onion/instance/hostname` (or `health-onion/hostname`) inside `debian-tor`-owned `/run/onion/instance`, allowing `debian-tor` to exfiltrate root-only secrets (e.g., `/run/onion/endgame/secrets.conf` or `/var/lib/poc/ssh/ssh_host_ed25519_key`) via `/status`.
  - **Fix:** Shared `O_DIRECTORY|O_NOFOLLOW` + `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY` + `S_ISREG` + `st_size <= 64` + `^[a-z2-7]{56}\.onion$` hostname reader across all 4 callers; validate `instance_address` in `health.py`; add `ProtectSystem=strict` + `InaccessiblePaths=/var/lib/poc/ssh /run/onion/endgame` to `onion-selfcheck` and `onion-health`; add behavioural symlink test.

### Low

- **C6-L1:** `C5-L1` over-broadly treated every `selfcheck: "unknown"` (including HSFETCH failure when `own_state_after` succeeded) as unverified, resetting `unknown_streak` and advancing baseline. Fix: emit `own_read_ok` from `selfcheck.py`, only treat `own_read_ok == False` as unverified, preserve `unknown_streak` on unverified ticks, and never advance baseline when fresh own lists exclude `pub_set`.
- **C6-L2:** Planted symlink at `admin-onion/authorized_clients` aborts `prepare.py` before writing `torrc-admin`/`torrc`. Fix: write `torrc-admin`/`torrc` first, and unlink+recreate bad `debian-tor`-owned leaf entries with alert instead of aborting boot.
- **C6-L3:** `lockdown.sh` running `systemctl disable --now ssh sshd` may remove `/run/sshd`. Fix: add `RuntimeDirectory=sshd` + `RuntimeDirectoryPreserve=yes` to `onion-sshd`/`ob-sshd` and recreate `/run/sshd` in `lockdown.sh`.

### Info

- **C6-I1:** Fallback mount (`:1292`), fstab upgrade guard (`:1204`), and plan doc still reference `1775`.
- **C6-I2:** Root `stem` clients read `PROTOCOLINFO` cookie paths inside `tor-auth/`.
- **C6-I3:** Captcha generator timeout (180s) exceeds `TimeoutStartSec=120`.
- **C6-I4:** `selfcheck.py` sleeps 5s after any `"unknown"`, accelerating 15-minute HSDir re-query rate limits.
