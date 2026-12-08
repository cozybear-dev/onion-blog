# Onion Blog PoC Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the local Docker proof of concept from the design. That means a private Tor network, 4 EndGame fronts behind the Tor Project's Onionbalance, the split operator workstation, and a runnable PASS/FAIL script for every scenario in design §8.

**Architecture:** Everything runs on one Docker network marked `internal: true`, so it has no route out. Inside it run 3 directory authorities and 15 relays. These containers sit on that network:
- 4 fronts (Tor + EndGame + static files);
- 1 balancer (Tor + Onionbalance + a "guard" that drops fronts whose key is being used by someone else);
- an `op-admin` container;
- reader, flood and rogue tools.

The other three operator containers, `op-build`, `op-sign` and `op-vault`, have no network at all. Host-side Python scripts (stdlib only) play the Qubes dom0 role. They pipe data between containers with `docker exec`, run runbooks, and run scenarios. Downloads for images go through a separate `egress` Tor client that uses the owner's bridges.

**Tech Stack:**
- Debian 13 (`debian:trixie`, pinned by digest), Docker 26 + Compose 2.26;
- tor, onionbalance 0.2.4, vanguards, python3-stem, gnupg/gpgv, mat2, hugo and openssh, all as Debian 13 packages;
- EndGame V3 (nginx + Lua + Rust captcha) from a pinned `akshzyx/EndGame` commit;
- Python 3.13 with pytest (Debian package `python3-pytest`).

**Spec:** `docs/superpowers/specs/2026-11-27-onion-blog-design.md` (approved 2026-11-27). Read it before starting any task; section numbers below (§) refer to it.

## Global Constraints

- **No git commits, no `git add`.** Git stamps a name, email and time zone, and the owner must stay anonymous. Every task ends with "verify", never "commit". At the end, `git rev-list --all | wc -l` must still print `0`.
- **Clearnet use is limited to exactly these:**
  - pulling `debian:trixie`;
  - inside the `egress` image build only: `ca-certificates` over HTTP, then `tor` and the bridge plugin over HTTPS.
- **Everything else project-specific goes through `egress`** (Tor via the owner's bridges, SOCKS at `127.0.0.1:9050`): apt, git, cargo, advisory DBs and any web lookups. Builds must fail, not fall back, if `egress` is down. Don't use WebFetch or plain `curl` for project lookups from this machine.
- **Bridge lines live only in `~/.local/share/onion-poc/bridges.conf`** (mode 600), outside the repo. They never appear in the repo, in images or in logs.
- **Containers have no route out.** All PoC containers sit on network `tornet` (`internal: true`, subnet `172.30.0.0/16`). `op-build`, `op-sign` and `op-vault` use `network_mode: none`.
- **Throwaway inputs only:** throwaway keys, addresses and placeholder text, generic names (`front1`…`front4`, `balancer`), and bare unstyled HTML templates. Nothing distinctive is made here (§7.1).
- **Versions:** tor, onionbalance (0.2.4), vanguards and hugo come from Debian 13 packages. Record installed versions in `poc/results/versions.txt`.
- **EndGame:**
  - pinned `akshzyx/EndGame` commit;
  - `sourcecode/gobalance`, `tor-patch`, `i2pd.conf` and `tunnels.conf` removed;
  - no code is run from the cloned tree.
- **Container caps:** fronts `cpus: 2`, `mem_limit: 4g`; balancer `cpus: 1`, `mem_limit: 2g`.
- **On tmpfs only:**
  - front instance onion key: `/run/onion/instance/`;
  - EndGame KEY/SALT: `/run/onion/endgame/`;
  - balancer master key: `/run/ob/master.key`.
- **Logging:** nginx `access_log off`. Tor and nginx logs go to `/run/...` (tmpfs).
- **Listeners:** no listening socket on any non-loopback address inside fronts or the balancer.
- **No captcha bypass in the `front` image target.** Test-only behavior lives only in the `front-test` target.
- **Thresholds**, exact values from §8, defined once in `poc/lib/pocblog/thresholds.py`:
  - break level L = fresh-reader success < 20% against one front with every defense off;
  - flood scenarios run at 4 × L against 4 defended fronts;
  - PASS = success ≥ 80% (reaching the queue or captcha page within 60 s) **and** median ≤ 3 × the no-flood baseline median;
  - detection and drop ≤ 15 min (900 s);
  - vanguards are kept unless they cost > 10 percentage points of success.
- **Plan-level definitions** (the spec left these open; these are fixed now, before any run):
  - a defense "measurably helps" if, with it on, success is ≥ 10 percentage points higher **or** the median is ≥ 25% lower than with it off;
  - "reader success stays within the baseline range" (scenarios 4 and 6) uses the same `flood_passes` rule as the floods.
- **Admin-key impersonation mitigation** (spec §6.2 / §11):
  - `op-admin` pins every machine's SSH host key at provisioning (`StrictHostKeyChecking yes`);
  - the master key is re-provisioned only inside a planned-reboot window of at most 600 s that the operator opens right before the reboot;
  - the residual risk (a disk seized inside that window) is written into `SUMMARY.md`.
- **Checkpoint:** after the baseline and L are measured, stop and show the owner `poc/results/s1_baseline.json` and `poc/results/break_level.json` before running anything further.
- **PoC compressions of production values:**
  - activation slot every 300 s (production: 86400 s at 00:00 UTC);
  - "balancer unreachable" timeout 180 s (production: 30 min).
- **Balancer loss:** unplanned loss = key stolen; the operator confirms before moving; nothing moves automatically (§6.5).
- **Signing:** OpenPGP for all signing. Fronts verify with `gpgv`.
- **Python:** stdlib plus Debian Python packages only; no pip. Host-side scripts use only the stdlib and the stdlib-only modules of `poc/lib/pocblog`.
- **Downloaded code is untrusted.** Each download goes into its own new, empty directory, and is never executed in place; Dockerfiles `COPY` specific files out of it.

## Review Focus

1. **Intro points rotating during a flood must not get healthy fronts dropped.** Tor rotates intro points under load, and the published descriptor can briefly lead the front's own report. Expected: no drop unless an unreported point persists across 2 consecutive checks. Tests: Task 7 `test_unknown_points_must_persist_two_checks`, and Task 18's assertion that `dropped.json` is empty after both flood scenarios.
2. **An upload still in progress, or a truncated bundle, must not get activated.** Expected: `*.part` files are ignored and truncated tars are rejected with a reason. Tests: Task 5 `test_process_inbox_ignores_part_files` and `test_truncated_bundle_rejected`.
3. **Several bundles staged within one slot, and slot boundaries.** Expected: the highest valid version activates at the first slot boundary after staging, never before it. Tests: Task 5 `test_activate_due_not_before_slot` and `test_activate_due_picks_highest_staged_version`.
4. **A front reboots between registrations, so its instance address goes stale.** Expected: registration is idempotent and replaces stale addresses. Tests: Task 7 `test_render_ob_config_replaces_stale_instances`, and Task 14 re-registering after a `docker restart front2`.
5. **Secrets in unusual forms.** These include binary files, CRLF line endings, a key pasted into a Markdown post, and EXIF in PNG and WebP, not just JPEG. Expected: all of them are caught. Tests: Task 4 `test_find_secrets_detects_key_in_binary_and_crlf` and `test_image_metadata_png_webp_jpeg`.

---

## File Structure

```
poc/
  compose.yaml                  all PoC services, networks, volumes (Task 2, extended by later tasks)
  bin/build.sh                  checks egress, then `docker compose build` (Task 2)
  egress/                       Dockerfile, torrc, compose.yaml, check.sh (Task 1)
  images/base/                  Dockerfile, apt-tor.conf, BASE_DIGEST (Task 2)
  images/tools/Dockerfile       git, cargo, rustc for fetching/vendoring/auditing (Task 9)
  lib/pocblog/                  shared Python package (Tasks 3–7)
    thresholds.py stats.py leakcheck.py bundle.py statement.py clientauth.py
    introcheck.py descriptors.py obconfig.py
  lib/tests/                    pytest unit tests + conftest.py (gpg fixtures)
  tornet/                       Dockerfile, init.py, entrypoint.py, torrc templates (Task 8)
  endgame/                      fetch.sh, PINNED_COMMIT, upstream/ (clone), kept/, vendor/, markers.txt, check_audit.py (Task 9)
  audit/endgame.md              audit note (Task 9)
  front/                        Dockerfile (targets front, front-test), entrypoint.py, activate.py,
                                selfcheck.py, health.py, torrc-*.tmpl, sshd_config, supervisord.conf,
                                nginx/nodefense.conf, nginx/endgame/ (Tasks 10–11)
  balancer/                     Dockerfile, entrypoint.py, guard.py, torrc.tmpl, sshd_config, supervisord.conf (Task 12)
  operator/build/               Dockerfile, publish.py, site/ (Hugo config, bare layouts, placeholder posts) (Task 13)
  operator/sign/                Dockerfile, sign.py (Task 13)
  operator/admin/               Dockerfile, torrc, ssh_config.tmpl (Task 14)
  operator/vault/               Dockerfile, vault.py (Task 14)
  runbooks/                     host-side: common.py provision.py register_fronts.py reprovision_master.py
                                publish.py watch_balancer.py move_address.py (Tasks 14, 21)
  reader/                       Dockerfile, measure.py (Task 15)
  flood/                        Dockerfile, flood.py (Task 15)
  rogue/                        entrypoint.py (modes front-clone, master-hijack; built from front-test) (Task 15)
  tests/integration/            host-side check_*.py per infrastructure task
  scenarios/                    harness.py, endgame_cookie.py, s1…s9 scripts, run_all.py (Tasks 16–22)
  results/                      JSON outputs, versions.txt, SUMMARY.md
```

**How to run unit tests:** `docker compose -f poc/compose.yaml run --rm libtest pytest -q /opt/pocblog/tests/<file>`. This uses the `libtest` service from Task 2.

**How to run host checks:** `python3 poc/tests/integration/check_<x>.py`. Each one prints `PASS <name>` and exits 0, or prints `FAIL <name>: <reason>` and exits 1.

---

### Task 1: Egress Tor client over the owner's bridges

**Files:**
- Create: `poc/egress/Dockerfile`, `poc/egress/torrc`, `poc/egress/compose.yaml`, `poc/egress/check.sh`
- Create (outside repo): `~/.local/share/onion-poc/bridges.conf`

**Interfaces:**
- Produces: a SOCKS5 proxy at host `127.0.0.1:9050`, published from container `egress` on its own bridge network. Every later download uses `socks5h://127.0.0.1:9050`.

- [ ] **Step 1: Get bridge lines from the owner.** Call `request_secret` with label "Tor bridge lines (obfs4 or webtunnel), 2–3 lines" and `delivery: file`. Write the lines to `~/.local/share/onion-poc/bridges.conf` with mode 600, each line starting `Bridge `. If `request_secret` isn't available to you, stop and ask the owner.
- [ ] **Step 2: Write `poc/egress/check.sh`.** It should:
  - run `curl -sS --max-time 120 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip` and require `"IsTor":true`;
  - run `docker exec egress ss -Htn state established` and require every remote IP to appear in `bridges.conf`;
  - run `docker exec egress grep -c '^Bridge ' /etc/tor/bridges.conf` and require it to be ≥ 1.

  It exits 1 on any failure.
- [ ] **Step 3: Run it to verify it fails.** Run `bash poc/egress/check.sh`. Expected: a non-zero exit (nothing listening on 9050).
- [ ] **Step 4: Build the egress image.** Start the Dockerfile `FROM debian:trixie@sha256:<digest>`; pull once and record the digest in `poc/images/base/BASE_DIGEST`. Then:
  - `RUN apt-get update && apt-get install -y ca-certificates` (the HTTP default; generic package);
  - rewrite `/etc/apt/sources.list.d/debian.sources` to `https://deb.debian.org`;
  - install `tor` and `lyrebird` (confirm the name with `apt-cache policy lyrebird obfs4proxy`, and use whichever exists).

  `torrc`:
  - `UseBridges 1`
  - `ClientTransportPlugin obfs4,webtunnel exec /usr/bin/lyrebird`
  - `%include /etc/tor/bridges.conf`
  - `SocksPort 0.0.0.0:9050`
  - `SocksPolicy accept 172.16.0.0/12, reject *`
  - `Log notice stdout`

  Compose:
  - mounts `bridges.conf` read-only at `/etc/tor/bridges.conf`;
  - publishes `127.0.0.1:9050:9050`;
  - `restart: unless-stopped`.

  If the owner's bridges are webtunnel, confirm that `lyrebird -version` lists webtunnel. Otherwise stop and ask for obfs4 lines.
- [ ] **Step 5: Run it to verify it passes.** Run `docker compose -f poc/egress/compose.yaml up -d --build && sleep 90 && bash poc/egress/check.sh`. Expected: exit 0, and the tor log shows `Bootstrapped 100%`.

### Task 2: Base image with apt over Tor, compose skeleton, libtest runner

**Files:**
- Create: `poc/images/base/Dockerfile`, `poc/images/base/apt-tor.conf`, `poc/compose.yaml`, `poc/bin/build.sh`, `poc/tests/integration/check_base.py`

**Interfaces:**
- Produces:
  - image `poc-base`, with tor, python3, python3-stem, python3-cryptography, python3-yaml, python3-pytest, gnupg, gpgv, curl, iproute2, procps, supervisor and netcat-openbsd. It also contains `/opt/pocblog` (the lib, via `COPY poc/lib`) and `PYTHONPATH=/opt/pocblog`;
  - compose network `tornet` (`internal: true`, `172.30.0.0/16`);
  - compose service `libtest` (`poc-base`, mounting `./lib:/opt/pocblog:ro`, `network_mode: none`).
- Every later Dockerfile starts `FROM poc-base` and builds with `build: { network: host }`.

- [ ] **Step 1: Write `check_base.py`.** It asserts these four things:
  - **(a)** `docker run --rm poc-base tor --version` matches `^Tor version 0\.4\.`.
  - **(b)** `python3 -c "import stem, cryptography, yaml, pytest"` exits 0 in the image.
  - **(c)** With `egress` stopped, `bin/build.sh` exits non-zero. This shows the build fails closed.
  - **(d)** `docker run --rm --network poc_tornet poc-base curl -m 5 -sS https://1.1.1.1` exits non-zero. This shows there is no route out.

  The check restarts `egress` at the end.
- [ ] **Step 2: Run it to verify it fails.** Run `python3 poc/tests/integration/check_base.py`. Expected: `FAIL` (image missing).
- [ ] **Step 3: Write the image, compose and build script.**
  - `apt-tor.conf` contains `Acquire::http::Proxy "socks5h://127.0.0.1:9050"; Acquire::https::Proxy "socks5h://127.0.0.1:9050";`. Keep Debian's `http://deb.debian.org` sources, because Release signatures provide integrity inside Tor.
  - `bin/build.sh` first runs `poc/egress/check.sh` (abort on failure), then `docker compose -f poc/compose.yaml build "$@"`. It also writes `dpkg-query -W tor onionbalance vanguards hugo` output (where installed) to `poc/results/versions.txt`.
- [ ] **Step 4: Run it to verify it passes.** Run `bash poc/bin/build.sh libtest && python3 poc/tests/integration/check_base.py`. Expected: `PASS check_base`.

### Task 3: Lib — thresholds and statistics

**Files:**
- Create: `poc/lib/pocblog/__init__.py`, `poc/lib/pocblog/thresholds.py`, `poc/lib/pocblog/stats.py`, `poc/lib/tests/test_stats.py`

**Interfaces:**
- Produces, in `thresholds.py` (constants, exact values):
  - `BREAK_SUCCESS_MAX = 0.20`
  - `FLOOD_MULTIPLIER = 4`
  - `PASS_SUCCESS_MIN = 0.80`
  - `REACH_TIMEOUT_S = 60`
  - `MEDIAN_MAX_FACTOR = 3.0`
  - `DETECT_DROP_MAX_S = 900`
  - `VANGUARDS_MAX_COST_PP = 10.0`
  - `DEFENSE_HELPS_MIN_PP = 10.0`
  - `DEFENSE_HELPS_MIN_MEDIAN_GAIN = 0.25`
  - `SLOT_SECONDS_POC = 300`
  - `ADMIN_TIMEOUT_S_POC = 180`
  - `INTRO_HISTORY_WINDOW_S = 3600`
  - `GUARD_PERSIST_CHECKS = 2`
- Produces, in `stats.py` (stdlib only):
  - `@dataclass(frozen=True) Attempt(ok: bool, seconds: float | None)`
  - `@dataclass(frozen=True) Summary(attempts: int, successes: int, success_rate: float, median_s: float | None, p90_s: float | None)` with `to_dict()` / `from_dict()`
  - `summarize(attempts: list[Attempt]) -> Summary`, where the median and p90 are taken over successful attempts only
  - `flood_passes(under: Summary, baseline: Summary) -> bool`
  - `find_break_level(measure_at: Callable[[float], Summary], start_rate: float, bisect_steps: int = 3, max_rate: float = 10_000) -> float`, which raises `BreakLevelNotFound`
  - `vanguards_acceptable(on: Summary, off: Summary) -> bool`
  - `defense_helps(on: Summary, off: Summary) -> bool`

- [ ] **Step 1: Write the failing tests.**

```python
def test_summarize_median_over_successes_only():
    s = summarize([Attempt(True, 2.0), Attempt(True, 4.0), Attempt(False, None)])
    assert (s.attempts, s.successes) == (3, 2) and s.median_s == 3.0
    assert abs(s.success_rate - 2/3) < 1e-9
def test_flood_passes_boundaries():
    base = Summary(50, 50, 1.0, 10.0, 12.0)
    assert flood_passes(Summary(50, 40, 0.80, 30.0, 40.0), base)        # exactly 80%, exactly 3x
    assert not flood_passes(Summary(50, 39, 0.78, 10.0, 12.0), base)
    assert not flood_passes(Summary(50, 50, 1.0, 30.01, 40.0), base)
def test_find_break_level_doubles_then_bisects():
    f = lambda r: Summary(30, 0 if r >= 13 else 30, 0.0 if r >= 13 else 1.0, None, None)
    assert find_break_level(f, start_rate=1) == 13.0   # 1,2,4,8,16 -> bisect 12,14,13
def test_find_break_level_gives_up():
    with pytest.raises(BreakLevelNotFound):
        find_break_level(lambda r: Summary(10, 10, 1.0, 1.0, 1.0), 1, max_rate=64)
def test_vanguards_cost_rule():
    off = Summary(100, 90, 0.90, 5.0, 6.0)
    assert vanguards_acceptable(Summary(100, 80, 0.80, 5.0, 6.0), off)      # 10 pp exactly
    assert not vanguards_acceptable(Summary(100, 79, 0.79, 5.0, 6.0), off)
def test_defense_helps_rule():
    off = Summary(100, 60, 0.60, 20.0, 30.0)
    assert defense_helps(Summary(100, 70, 0.70, 20.0, 30.0), off)            # +10 pp
    assert defense_helps(Summary(100, 60, 0.60, 15.0, 30.0), off)            # median 25% lower
    assert not defense_helps(Summary(100, 65, 0.65, 18.0, 30.0), off)
```

- [ ] **Step 2: Run them to verify they fail.** Run `docker compose -f poc/compose.yaml run --rm libtest pytest -q /opt/pocblog/tests/test_stats.py`. Expected: ImportError.
- [ ] **Step 3: Implement `thresholds.py` and `stats.py` with the signatures above.** `find_break_level` doubles the rate from `start_rate` until success < `BREAK_SUCCESS_MAX`. It then bisects between the last passing and first failing rate, rounding to whole numbers, `bisect_steps` times. It returns the lowest failing rate it tested.
- [ ] **Step 4: Run the tests to verify they pass.** Expected: `6 passed`.

### Task 4: Lib — leak and secret checks

**Files:**
- Create: `poc/lib/pocblog/leakcheck.py`, `poc/lib/tests/test_leakcheck.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) Finding(path: str, kind: str, detail: str)`
  - `find_secrets(root: Path) -> list[Finding]`, which scans every file as bytes
  - `find_site_leaks(public_dir: Path) -> list[Finding]`
- Secret kinds:
  - `pem-private-key` (`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
  - `pgp-private-key` (`-----BEGIN PGP PRIVATE KEY BLOCK-----`)
  - `tor-hs-secret` (bytes `== ed25519v1-secret: type0 ==`)
  - `tor-client-auth-private` (`^[a-z2-7]{56}:descriptor:x25519:`)
  - `endgame-secret` (`^\s*(KEY|SALT)\s*=`)
  - `secret-filename` (`id_rsa`, `id_ed25519`, `hs_ed25519_secret_key`, `*.auth_private`, `secring.*`, `private-keys-v1.d`, `*.key`)
  - `archive-not-allowed` (`.zip`, `.gz`, `.tar`, `.7z` under the scanned tree)
- Site-leak kinds:
  - `external-resource`: `src=`, `srcset=`, `<link href=`, CSS `url(` or `@import` pointing to an absolute `http(s)://` or `//` URL. Plain `<a href>` links are allowed.
  - `javascript`: a `<script` tag, a `javascript:` URL, an `on[a-z]+=` attribute, or any `*.js` file.
  - `generator-meta`: `<meta name="generator"`.
  - `image-metadata`: JPEG APP1 `Exif\0\0` or XMP; PNG `eXIf`/`tEXt`/`iTXt`/`zTXt` chunks; WebP `EXIF`/`XMP ` chunks.
  - `non-utc-timestamp`: an ISO datetime in `datetime=` or `content=` attributes whose offset isn't `Z` or `+00:00`.

- [ ] **Step 1: Write the failing tests.** Each test builds a tmp tree and asserts the `kind` values found. The tests:
  - `test_clean_tree_has_no_findings`
  - `test_pem_and_pgp_private_keys_found`
  - `test_find_secrets_detects_key_in_binary_and_crlf`: a tor secret header embedded mid-file in random bytes, and a PEM key with `\r\n` line endings; both found.
  - `test_key_pasted_in_markdown_found`
  - `test_client_auth_public_line_not_flagged`: `descriptor:x25519:ABC…` is not flagged; `<56 chars>:descriptor:x25519:` is.
  - `test_secret_filenames_found`
  - `test_archives_flagged`
  - `test_external_resources_found_but_links_allowed`
  - `test_javascript_forms_found`
  - `test_generator_meta_found`
  - `test_image_metadata_png_webp_jpeg`: minimal hand-built byte fixtures for each format.
  - `test_non_utc_timestamp_found_utc_allowed`
- [ ] **Step 2: Run them to verify they fail.** Run `… pytest -q /opt/pocblog/tests/test_leakcheck.py`. Expected: ImportError.
- [ ] **Step 3: Implement `leakcheck.py` with the kinds and patterns above.** Use byte regexes, and HTML scanning with `html.parser`, not a third-party library.
- [ ] **Step 4: Run the tests to verify they pass.** Expected: all pass.

### Task 5: Lib — signed bundles, inbox processing, slot activation

**Files:**
- Create: `poc/lib/pocblog/bundle.py`, `poc/lib/tests/conftest.py`, `poc/lib/tests/test_bundle.py`

**Interfaces:**
- Consumes: `leakcheck.find_secrets`.
- Produces:
  - `@dataclass(frozen=True) Manifest(version: int, files: dict[str, str])`, mapping each relative path to its sha256 hex; stored as `MANIFEST.json` at the tar root.
  - `make_bundle(public_dir: Path, version: int, out_dir: Path, source_date_epoch: int) -> Path` returns `out_dir/bundle-{version}.tar`. The output is deterministic: sorted members, `mtime=source_date_epoch`, uid/gid 0, mode 0644 for files and 0755 for directories. It raises `LeakError(findings)` if `find_secrets` finds anything.
  - `verify_bundle(tar_path: Path, sig_path: Path, keyring: Path) -> Manifest` runs `gpgv --keyring`, checks every hash, and rejects absolute paths, `..`, symlinks and devices. It raises `BundleError(reason)`.
  - `process_inbox(inbox: Path, state_dir: Path, keyring: Path, now: float) -> list[int]`. It:
    - handles only `bundle-N.tar` files that have a matching `.sig`;
    - ignores `*.part`;
    - rejects N ≤ the current version, or N already staged;
    - extracts accepted bundles to `state_dir/releases/N` and records `staged_at`;
    - moves rejected files to `inbox/rejected/` with a `<name>.reason` text file;
    - returns the versions it staged.
  - `activate_due(state_dir: Path, now: float, slot_seconds: int) -> int | None`. A staged release becomes due at the first slot boundary strictly after `staged_at`, where boundaries fall at multiples of `slot_seconds` in epoch time. It activates the highest due version by an atomic symlink swap of `state_dir/current`, writes `state_dir/version`, and returns that version, or `None` if nothing is due.
  - `current_version(state_dir: Path) -> int`, which returns 0 if none is active.
- conftest fixtures:
  - `gpg_key(tmp_path) -> GpgKey(home: Path, keyring: Path, fpr: str)`, using `gpg --batch --quick-gen-key` with an ed25519 key and no passphrase;
  - `sign(key: GpgKey, path: Path) -> Path`, which writes a detached `.sig`.

- [ ] **Step 1: Write the failing tests.**
  - `test_make_bundle_is_deterministic`: two runs give identical bytes, and every member has mtime == SDE.
  - `test_make_bundle_refuses_secrets`
  - `test_verify_accepts_good_bundle`
  - `test_unsigned_bundle_rejected`
  - `test_tampered_bundle_rejected`: flip one byte after signing.
  - `test_bundle_signed_by_other_key_rejected`
  - `test_path_traversal_member_rejected`
  - `test_truncated_bundle_rejected`
  - `test_process_inbox_ignores_part_files`
  - `test_rollback_rejected`: with current = 5, bundle 4 and bundle 5 are both rejected with reason files containing `rollback`.
  - `test_activate_due_not_before_slot`: staged_at 100, slot 300, `now=299 → None`, `now=300 → version`.
  - `test_activate_due_picks_highest_staged_version`
- [ ] **Step 2: Run them to verify they fail.** Expected: ImportError.
- [ ] **Step 3: Implement `bundle.py` with the signatures above.** Use `tarfile` with a filter that rejects unsafe members, and `subprocess.run(["gpgv", "--keyring", keyring, sig, tar])`.
- [ ] **Step 4: Run the tests to verify they pass.**

### Task 6: Lib — address statements and client-auth keys

**Files:**
- Create: `poc/lib/pocblog/statement.py`, `poc/lib/pocblog/clientauth.py`, `poc/lib/tests/test_statement.py`, `poc/lib/tests/test_clientauth.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) Statement(issued: str, current: str, backup: str, supersedes: str | None)`
  - `render_statement(st) -> str`, which produces exactly this text:

    ```
    blog-address-statement v1
    issued: <YYYY-MM-DDTHH:MM:SSZ>
    current: <56 base32 chars>.onion
    backup: <56 base32 chars>.onion
    supersedes: <56 base32 chars>.onion | none
    ```

  - `parse_statement(text) -> Statement`, which is strict and raises `StatementError`
  - `verify_statement(asc: Path, keyring: Path) -> Statement`, which runs `gpgv --output -` on the clear-signed file and parses **only the signed content**
  - in `clientauth.py`: `generate_keypair() -> tuple[str, str]` returning `(pub_b32, priv_b32)` from X25519 via `cryptography`, in uppercase base32 without padding (52 chars); `auth_file_line(pub_b32) -> str` returning `descriptor:x25519:{pub}`; `auth_private_line(onion_addr_no_suffix, priv_b32) -> str` returning `{addr}:descriptor:x25519:{priv}`

- [ ] **Step 1: Write the failing tests.**
  - `test_render_parse_roundtrip`
  - `test_parse_rejects_bad_onion`
  - `test_parse_rejects_non_utc_issued`
  - `test_verify_statement_good_key`
  - `test_verify_statement_forged_key_rejected`
  - `test_text_outside_signature_ignored`: prepend a fake `current:` line outside the clear-signed block; the parsed result keeps the signed value.
  - `test_keypair_lengths_and_alphabet`
  - `test_pub_derives_from_priv`
  - `test_private_line_is_flagged_by_leakcheck`
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement both modules with the signatures above.**
- [ ] **Step 4: Run the tests to verify they pass.**

### Task 7: Lib — intro-point history, drop decisions, descriptors, Onionbalance config

**Files:**
- Create: `poc/lib/pocblog/introcheck.py`, `poc/lib/pocblog/descriptors.py`, `poc/lib/pocblog/obconfig.py`, plus a test file for each.

**Interfaces:**
- Produces:
  - `IntroHistory(window_s: int = 3600)` with `record(points: Iterable[str], now: float)`, `known(now: float) -> set[str]`, `to_json() -> str` and `from_json(s) -> IntroHistory`
  - `unknown_points(published: set[str], history: IntroHistory, now: float) -> set[str]`
  - `class Decision(Enum)`: `KEEP`, `DROP_SELF_REPORTED_MISMATCH`, `DROP_UNREPORTED_INTRO_POINTS`
  - `DropDecider(persist_checks: int = 2, window_s: int = 3600)` with `observe(front: str, health: dict | None, published: set[str] | None, now: float) -> Decision`. `health` is the front's `/status` JSON (Task 10), or `None` if it was unreachable. The rules:
    - `selfcheck == "mismatch"` → drop immediately;
    - no successful health report yet → `KEEP`;
    - points that are published but not in the union of reported `recent_intro_points` (within the window), for `persist_checks` consecutive observations → `DROP_UNREPORTED_INTRO_POINTS`;
    - **an unreachable health endpoint alone never drops a front.**
  - `intro_auth_keys(desc_text: str, onion_address: str) -> set[str]`, which decrypts with stem `HiddenServiceDescriptorV3` and returns the base64 ed25519 auth key of each intro point
  - `render_ob_config(master_key_path: str, instances: list[tuple[str, str]]) -> str`, where instances are `(name, address.onion)` and the output is Onionbalance v3 YAML. It raises `ValueError` on a malformed address or a duplicate name.

- [ ] **Step 1: Write the failing tests.**
  - `test_selfcheck_mismatch_drops_immediately`
  - `test_timeouts_alone_never_drop`: 100 observations with `health=None` and published ⊆ known → always `KEEP`.
  - `test_no_drop_before_first_health_report`
  - `test_unknown_points_must_persist_two_checks`: the 1st observation → `KEEP`, the 2nd → `DROP_UNREPORTED_INTRO_POINTS`.
  - `test_rotation_reported_in_time_keeps`: an unknown point appears, then the next health report includes it → `KEEP`, and the counter resets.
  - `test_front_gone_rogue_points_drop`
  - `test_history_window_expires_points`
  - `test_intro_auth_keys_from_created_descriptor`: build a descriptor with `HiddenServiceDescriptorV3.create(...)` and 3 intro points, then assert 3 keys come back.
  - `test_render_ob_config_replaces_stale_instances`: rendering `[front1@A, front2@C]` after a previous `[front1@A, front2@B]` contains C and not B.
  - `test_render_ob_config_rejects_bad_address`
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the three modules with the signatures above.** Check the YAML shape against the Debian package's `/usr/share/doc/onionbalance` example config, or `onionbalance-config` output inside `poc-base`.
- [ ] **Step 4: Run the tests to verify they pass.** Then run the whole lib suite (`pytest -q /opt/pocblog/tests`). Expected: everything passes.

### Task 8: Private Tor network

**Files:**
- Create: `poc/tornet/Dockerfile` (FROM poc-base), `poc/tornet/init.py`, `poc/tornet/entrypoint.py`, `poc/tornet/torrc-authority.tmpl`, `poc/tornet/torrc-relay.tmpl`, `poc/tornet/torrc-client-common`, `poc/tests/integration/check_tornet.py`
- Modify: `poc/compose.yaml`. Add `tornet-init` (one-shot), `auth1`–`auth3` (static IPs `172.30.0.11`–`13`), and `relay` (`scale: 15`). Add volume `tornet-conf`, mounted read-only at `/etc/poc/tornet` everywhere tor runs.

**Interfaces:**
- Produces:
  - `/etc/poc/tornet/client.conf`: `TestingTorNetwork 1` plus the 3 `DirAuthority` lines. Every PoC torrc starts with `%include /etc/poc/tornet/client.conf`.
  - Authority keys, under `tornet-conf/auth{1..3}/keys`.

The configs are modelled on chutney's `authority`, `relay-non-exit` and `client` templates. You may fetch chutney through `egress` into a new empty directory, as a read-only reference.

The authority torrc includes `TestingDirAuthVoteGuard *`, `TestingDirAuthVoteHSDir *`, `AuthDirMaxServersPerAddr 0` and `ExitRelay 0`. Relays use `AssumeReachable 1`, `ExitRelay 0` and `ORPort 5000`.

- [ ] **Step 1: Write `check_tornet.py`.** It runs `docker compose up -d tornet-init auth1 auth2 auth3 relay`, then starts a throwaway `poc-base` client on `tornet`. It asserts:
  - **(a)** the client log shows `Bootstrapped 100%` within 600 s;
  - **(b)** via stem `GETINFO ns/all`, at least 15 relays have both the `Guard` and `HSDir` flags;
  - **(c)** `curl -m 5 https://1.1.1.1` from the client fails.
- [ ] **Step 2: Run it to verify it fails.**
- [ ] **Step 3: Implement `init.py`.** It uses `tor-gencert --create-identity-key` with `--passphrase-fd 0` and an empty passphrase, and `tor --list-fingerprint` for each authority. It writes keys and `client.conf`, and is idempotent (a no-op if `client.conf` exists). `entrypoint.py` renders the role torrc (`ROLE=authority|relay`, nickname derived from the hostname) and execs tor.
- [ ] **Step 4: Run it to verify it passes.** Expected: `PASS check_tornet`.

### Task 9: EndGame fetch, trim, audit and component decisions

**Files:**
- Create:
  - `poc/images/tools/Dockerfile` (FROM poc-base; adds git, cargo, rustc and `cargo-audit` if Debian packages it)
  - `poc/endgame/fetch.sh`, `poc/endgame/PINNED_COMMIT`, `poc/endgame/markers.txt`
  - `poc/endgame/kept/` (copied files), `poc/endgame/vendor/` (vendored crates)
  - `poc/endgame/check_audit.py`, `poc/audit/endgame.md`

**Interfaces:**
- Produces:
  - `poc/endgame/kept/`: the only EndGame files any image may `COPY`.
  - `markers.txt`: one line `queue: <exact substring>` and one line `captcha: <exact substring>`, identifying EndGame's queue and captcha pages.
  - The audit note's **"Cookie scheme"** section. It says either `mintable: yes` (cookie computable from KEY/SALT plus values the client knows, with the exact algorithm) or `mintable: no`. Task 11 relies on this.
  - The audit note's **"nginx + Lua source"** decision, used by Task 11.

- [ ] **Step 1: Write `check_audit.py`.** It asserts:
  - `PINNED_COMMIT` is 40 lowercase hex characters and equals `git -C poc/endgame/upstream rev-parse HEAD`;
  - none of these exist under `kept/`: `sourcecode/gobalance`, `tor-patch`, `i2pd.conf`, `tunnels.conf`, `torrc2`, `torrc3`;
  - every file under `kept/` has a row in the `poc/audit/endgame.md` file table with a matching sha256;
  - the note contains the headings `## Cookie scheme`, `## Markers`, `## nginx + Lua source`, `## Third-party components`, `## Removed files` and `## Signed-archive comparison (production gate)`;
  - `markers.txt` has both lines.
- [ ] **Step 2: Run it to verify it fails.**
- [ ] **Step 3: Write `fetch.sh` and run it.** It uses the tools container (`--network host`, `ALL_PROXY=socks5h://127.0.0.1:9050`, `git -c http.proxy=socks5h://127.0.0.1:9050`) to clone `https://github.com/akshzyx/EndGame` into the new empty directory `poc/endgame/upstream/`.
  - On the first run it writes `PINNED_COMMIT` from `HEAD`; afterwards it checks out the pinned commit.
  - It copies the keep-list into `kept/`. The initial keep-list is `nginx.conf`, `site.conf`, `lua/`, `resty/`, `naxsi_core.rules`, `naxsi_whitelist.rules`, `sourcecode/captcha-source/`, and, as read-only references, `torrc`, `endgame.config`, `sysctl.conf` and `limits.conf`.
  - It runs `cargo vendor` for `captcha-source` into `vendor/`, with `Cargo.lock` kept.

  Read `setup.sh`, `startup.sh`, `getdependencies.sh`, `nginx-update.sh`, `dependencies`, `aptpreferences` and `repokeys` in place, and **don't execute them**. Record what they install and from where.
- [ ] **Step 4: Decide the nginx + Lua source, in this order of preference.** Record the result in the note.
  1. Debian 13 packages (`libnginx-mod-http-lua`, `libnginx-mod-http-ndk`, the `lua-resty-*` libraries cap.lua needs, and `libnginx-mod-http-naxsi`). Check with `apt-cache policy` in `poc-base`.
  2. OpenResty's signed apt repo for Debian 13, fetched via egress, with the signing-key fingerprint recorded.
  3. Building from the upstream release tags that EndGame's scripts use, with tarball sha256 recorded.

  naxsi follows the same order. If no option works, drop naxsi and say so in the note (the static site takes no input). Anything still taken from `kept/resty` must match an upstream tag hash; otherwise use the packaged library.
- [ ] **Step 5: Audit.** Read every kept file line by line. For each one, fill the table with path, sha256, purpose, findings and keep/modify/drop. Then:
  - Run `cargo audit` on `captcha-source`, using an advisory DB cloned via egress, and paste the output.
  - Write the Cookie scheme and Markers sections.
  - Under Signed-archive comparison, write "pending — production gate".
- [ ] **Step 6: Run the check to verify it passes.** Run `python3 poc/endgame/check_audit.py`. Expected: `PASS check_audit`.

### Task 10: Front core (onions, admin, inbox, activation, health, self-check)

**Files:**
- Create:
  - `poc/front/Dockerfile` (targets `front-test` now; `front` is added in Task 11)
  - `poc/front/entrypoint.py`, `poc/front/activate.py`, `poc/front/health.py`, `poc/front/selfcheck.py`
  - `poc/front/torrc-public.tmpl`, `poc/front/torrc-admin.tmpl`, `poc/front/sshd_config`, `poc/front/supervisord.conf`, `poc/front/nginx/nodefense.conf`
  - `poc/tests/integration/check_front.py`
- Modify: `poc/compose.yaml`. Add `front1`–`front4` via a YAML anchor:
  - `build.target: ${FRONT_TARGET:-front}`, `cpus: 2`, `mem_limit: 4g`;
  - tmpfs `/run/onion`;
  - volume `frontN-persist` at `/var/lib/poc`;
  - env `INTRO_DOS`, `POW_QUEUE`, `VANGUARDS` (default `1`) and `ENDGAME_FILTER` (default `on`).

**Interfaces:**
- Consumes: `bundle.process_inbox`, `bundle.activate_due`, `introcheck.IntroHistory`, `introcheck.unknown_points`, `descriptors.intro_auth_keys`, `thresholds`.
- Produces, inside each front:
  - `/run/onion/instance/hostname`: the fresh instance address on every boot, with `ob_config` containing `MasterOnionAddress <addr>` taken from `/var/lib/poc/master_address`.
  - Admin onion `/var/lib/poc/admin-onion` (port 22 → `127.0.0.1:22`; client auth `authorized_clients/operator.auth`).
  - Health onion `/var/lib/poc/health-onion` (port 80 → `127.0.0.1:8081`; client auth `authorized_clients/balancer.auth`).
  - sshd on `127.0.0.1:22`:
    - `PasswordAuthentication no`;
    - root key-only, from `/var/lib/poc/ssh/admin.pub`;
    - user `inbox`: `ForceCommand internal-sftp`, `ChrootDirectory /srv/inbox-chroot`, writable `upload/`, key `/var/lib/poc/ssh/inbox.pub`.
  - `GET http://127.0.0.1:8081/status` returns JSON with these fields:
    - `instance_address`
    - `own_intro_points` (list)
    - `recent_intro_points` (list, history window)
    - `selfcheck` (`ok`, `mismatch` or `unknown`)
    - `checked_at`
    - `bundle_version`
  - The content keyring at `/var/lib/poc/content.gpg`.
  - Activation state in `/var/lib/poc/site/` (`current` symlink → `releases/N`).
  - nginx root `/var/lib/poc/site/current`.
- Process behavior:
  - **tor-public:** `HiddenServiceDir /run/onion/instance`, `HiddenServicePort 80 127.0.0.1:8080`, `HiddenServiceExportCircuitID haproxy`, `HiddenServiceOnionbalanceInstance 1`, `HiddenServiceNumIntroductionPoints 3`. `HiddenServiceMaxStreams` and `HiddenServiceMaxStreamsCloseCircuit 1` use EndGame's values from `kept/torrc` and `kept/endgame.config`.
    - `INTRO_DOS=1` adds `HiddenServiceEnableIntroDoSDefense 1`, `…RatePerSec 30` and `…BurstPerSec 120`.
    - `POW_QUEUE=1` adds `HiddenServicePoWDefensesEnabled 1`, `HiddenServicePoWQueueRate 250` and `HiddenServicePoWQueueBurst 2500`. First confirm with `tor --list-modules` that pow is built in; if not, record that in `versions.txt` and make the toggle a no-op that logs a warning.
    - Control port at `127.0.0.1:9051`.
  - **tor-admin:** a separate process with its own control port at `127.0.0.1:9152`. It hosts the admin and health onions.
  - **activate.py:** every 15 s, runs `process_inbox` on `/srv/inbox-chroot/upload`, then `activate_due(slot=SLOT_SECONDS_POC)`.
  - **selfcheck.py:** every 60 s, reads its own descriptor via `GETINFO hs/service/desc/id/<addr>` on 9051 and records it in history. It fetches the published descriptor via `HSFETCH` on 9152, and writes `/run/onion/selfcheck.json`. A mismatch is any point in `unknown_points` for 2 consecutive runs.
  - **vanguards:** a supervisor program, started only when `VANGUARDS=1`, attached to 9051. Use the Debian package, or else a pinned upstream tag fetched via egress.
  - **front-test target:** `nodefense.conf` is plain nginx on `127.0.0.1:8080` with `proxy_protocol` and `access_log off`, serving the root. `/etc/poc/TEST_IMAGE` exists in this target.

- [ ] **Step 1: Write `check_front.py`.** It runs `FRONT_TARGET=front-test`, brings up tornet and `front1`, and asserts:
  - **(a)** `stat -f -c %T /run/onion` is `tmpfs`, and `/run/onion/instance/hs_ed25519_secret_key` exists;
  - **(b)** after `docker restart front1`, `hostname` differs;
  - **(c)** `ss -Hltn` shows only `127.0.0.1` listeners;
  - **(d)** `/status` returns JSON containing all six keys;
  - **(e)** `nginx -T` contains `access_log off`, and `find / -name 'access.log*' -xdev` is empty;
  - **(f)** `sshd -T` shows `passwordauthentication no`, and the inbox match block has `forcecommand internal-sftp`;
  - **(g)** after `docker cp` of a signed test bundle into `upload/`, `version` becomes 1 after the next slot boundary, and not before it.
- [ ] **Step 2: Run it to verify it fails.**
- [ ] **Step 3: Implement the image and the scripts to the behavior above.** `entrypoint.py` creates the tmpfs dirs (0700, owned by `debian-tor`), writes `ob_config`, renders the torrcs from env, and execs supervisord.
- [ ] **Step 4: Run it to verify it passes.**

### Task 11: EndGame on the front (`front` target) and getting past the captcha in tests

**Files:**
- Modify: `poc/front/Dockerfile`. Add a builder stage that builds nginx + Lua per the Task 9 decision, plus the Rust captcha (`cargo build --offline --frozen --release` against `poc/endgame/vendor/`). Add the `front` target as the default.
- Create: `poc/front/nginx/endgame/` (site config adapted from `kept/site.conf` and `kept/nginx.conf`), `poc/scenarios/endgame_cookie.py`, `poc/tests/integration/check_endgame_front.py`
- Modify: `poc/front/entrypoint.py`. At each boot, generate a per-boot KEY/SALT with `secrets.token_hex(32)` into `/run/onion/endgame/secrets.conf` (mode 600). The `front` target exits 1 with `ENDGAME_FILTER=off refused in front image` if `ENDGAME_FILTER=off`.

**Interfaces:**
- Consumes: `markers.txt` and the audit note's Cookie scheme section from Task 9.
- Produces: `fetch_past_captcha(front_or_master_addr: str, path: str, via: str = "reader") -> bytes` in `poc/scenarios/endgame_cookie.py`.
  - **If the audit says `mintable: yes`:** read KEY/SALT via `docker exec frontN cat /run/onion/endgame/secrets.conf`, mint the cookie as the audit describes, and fetch through the `reader` container's tor using that cookie. When the master address is the target and the front is unknown, try each front's secrets.
  - **If `mintable: no`:** the `front-test` target only gets an nginx location that skips the captcha when header `X-Poc-Test-Pass` equals the per-boot token in `/run/onion/endgame/test_token`. Scenarios that need content run with `FRONT_TARGET=front-test`, and the `front` target must not contain that location.
- The EndGame site serves `root /var/lib/poc/site/current` in place of `proxy_pass`. It keeps the queue, per-circuit limits (via the PROXY protocol circuit ID), cookies, the captcha with a return to the queue after 3 failures, and naxsi if Task 9 kept it. It uses `access_log off`.

- [ ] **Step 1: Write `check_endgame_front.py`.** It brings up tornet, `front1` and `front2` (`front` target) plus `reader`, then asserts:
  - **(a)** fetching `/` via tor from `front1`'s instance address returns a body containing the `queue:` or `captcha:` marker;
  - **(b)** the KEY in `secrets.conf` differs between `front1` and `front2`, and changes after a restart;
  - **(c)** `docker compose run -e ENDGAME_FILTER=off front1` exits 1 with the refusal message;
  - **(d)** `fetch_past_captcha(front1_addr, "/")` returns the placeholder site's index HTML;
  - **(e)** `docker run --rm poc-front grep -r X-Poc-Test-Pass /etc/nginx` finds nothing.
- [ ] **Step 2: Run it to verify it fails.**
- [ ] **Step 3: Implement the builder stage, the site config, the KEY/SALT generation and `fetch_past_captcha` to the behavior above.**
- [ ] **Step 4: Run it to verify it passes.** Also re-run `check_front.py`; it must still pass on `front-test`.

### Task 12: Balancer (Onionbalance + guard)

**Files:**
- Create: `poc/balancer/Dockerfile` (FROM poc-base, adding `onionbalance` and `openssh-server`), `poc/balancer/entrypoint.py`, `poc/balancer/guard.py`, `poc/balancer/torrc.tmpl`, `poc/balancer/sshd_config`, `poc/balancer/supervisord.conf`, `poc/tests/integration/check_balancer.py`
- Modify: `poc/compose.yaml`. Add `balancer`, plus `balancer-b` under profile `move` with the same definition and its own volume. Both get `cpus: 1`, `mem_limit: 2g`, tmpfs `/run/ob`, and volume `balancer-persist` at `/var/lib/poc`.

**Interfaces:**
- Consumes: `obconfig.render_ob_config`, `introcheck.DropDecider`, `descriptors.intro_auth_keys`, `thresholds.GUARD_PERSIST_CHECKS`, and the front `/status` JSON.
- Produces, inside the balancer:
  - tor: `SocksPort 127.0.0.1:9050`, `ControlPort 127.0.0.1:9051` (cookie), `ClientOnionAuthDir /var/lib/poc/health-client-auth`; admin onion `/var/lib/poc/admin-onion` (port 22, client auth `operator.auth`); **no public onion**.
  - Onionbalance: supervisor program `onionbalance`, `autostart=false`, reading `/run/ob/config.yaml`. Confirm the CLI flags with `onionbalance --help`.
  - `/var/lib/poc/fronts.json`: `[{"name": "front1", "instance": "<addr>.onion", "health": "<addr>.onion"}, …]`.
  - `/run/ob/dropped.json`: `[{"name", "reason", "at"}]`.
  - `/run/ob/guard.log`.
- **guard.py:** every 60 s, for each front in `fronts.json` that hasn't been dropped:
  1. GET `http://<health>/status` through 9050, with a 30 s timeout; `None` on failure;
  2. `HSFETCH` the instance descriptor through 9051 and call `intro_auth_keys`;
  3. call `DropDecider.observe`;
  4. on a drop, re-render `config.yaml` without that front, append to `dropped.json`, and run `supervisorctl restart onionbalance`.

  Re-adding a front only happens through the Task 14 runbook.

- [ ] **Step 1: Write `check_balancer.py`.** It asserts:
  - **(a)** without `/run/ob/master.key`, supervisor reports `onionbalance` as `STOPPED`;
  - **(b)** `stat -f -c %T /run/ob` is `tmpfs`;
  - **(c)** `ss -Hltn` shows only `127.0.0.1` listeners;
  - **(d)** `guard.py --once --dry-run`, given a `fronts.json` naming an unreachable front, logs a `KEEP` decision.
- [ ] **Step 2: Run it to verify it fails.**
- [ ] **Step 3: Implement the image, the entrypoint and guard.py to the behavior above.** `guard.py` takes `--once` and `--dry-run` for testing.
- [ ] **Step 4: Run it to verify it passes.**

### Task 13: Operator content pipeline (`op-build`, `op-sign`)

**Files:**
- Create:
  - `poc/operator/build/Dockerfile` (FROM poc-base, adding `hugo` and `mat2`), `poc/operator/build/publish.py`
  - `poc/operator/build/site/`, containing:
    - `hugo.toml`: `timeZone = "UTC"`, `disableHugoGeneratorInject = true`, `enableGitInfo = false`;
    - bare `layouts/_default/{baseof,single,list}.html` with no CSS framework and no JS;
    - 2 placeholder posts, one including `static/img/test.jpg` with EXIF;
    - `content/verify.md` with placeholder text on how to check signatures.
  - `poc/operator/build/tests/test_publish.py`, `poc/operator/sign/Dockerfile` (FROM poc-base), `poc/operator/sign/sign.py`
- Modify: `poc/compose.yaml`. Add `op-build` and `op-sign` with `network_mode: none` and volumes `opbuild-work` and `opsign-home`.

The bare templates stand in for §7.1's "stock minimal Hugo theme". They're the most generic look possible, and they avoid fetching a third-party theme that would need its JS stripped.

**Interfaces:**
- Consumes: `leakcheck.find_secrets`, `leakcheck.find_site_leaks`, `bundle.make_bundle`.
- Produces:
  - In `publish.py`: `build_site(src: Path, out: Path, source_date_epoch: int) -> Path`. It runs `hugo --source src --destination out` with `TZ=UTC`, runs `mat2 --inplace` on every image, and copies each post's Markdown to `<post-url>/source.md`. It raises `PublishRefused(findings)` if `find_secrets(src)`, `find_secrets(out)` or `find_site_leaks(out)` finds anything. The CLI exits 2 and prints the findings.
  - In `sign.py`, all with `GNUPGHOME=/home/op/.gnupg`:
    - `sign_posts(public: Path) -> int` writes `source.md.asc` (detached, armored) next to each `source.md`;
    - `bundle_and_sign(public: Path, version: int, out: Path, sde: int) -> tuple[Path, Path]` returns `(tar, sig)`;
    - `export_public_key(out: Path) -> Path`.
  - The site serves `/keys/identity.asc`, `/keys/content.asc` and `/address.txt.asc` once Task 14 puts them into `site/static/`.

- [ ] **Step 1: Write the failing tests.** These run in `op-build` with `pytest`:
  - `test_build_output_has_no_leaks`: `find_site_leaks(out) == []`, and the test JPEG has no EXIF after the build.
  - `test_build_is_utc_and_has_no_generator`
  - `test_planted_tor_key_refuses`: copy a file starting with `== ed25519v1-secret: type0 ==` into `static/` → `PublishRefused` with kind `tor-hs-secret`, and no output directory left behind.
  - `test_planted_pem_in_post_refuses`
  - `test_source_md_copied_per_post`
- [ ] **Step 2: Run them to verify they fail.** Run `docker compose run --rm op-build pytest -q /opt/op/tests`.
- [ ] **Step 3: Implement `publish.py` and `sign.py` with the signatures above.**
- [ ] **Step 4: Run the tests to verify they pass.**

### Task 14: Operator admin and vault, and the provisioning, registration and publishing runbooks

**Files:**
- Create:
  - `poc/operator/admin/Dockerfile` (FROM poc-base, adding `openssh-client`), `poc/operator/admin/torrc`, `poc/operator/admin/ssh_config.tmpl`
  - `poc/operator/vault/Dockerfile` (FROM poc-base, adding `onionbalance`), `poc/operator/vault/vault.py`
  - `poc/runbooks/common.py`, `poc/runbooks/provision.py`, `poc/runbooks/register_fronts.py`, `poc/runbooks/reprovision_master.py`, `poc/runbooks/publish.py`
  - `poc/tests/integration/check_operator.py`
- Modify: `poc/compose.yaml`. Add `op-admin` (on `tornet`, volume `opadmin-home`) and `op-vault` (`network_mode: none`, volume `opvault-home`).

**Interfaces:**
- Consumes: `clientauth.*`, `statement.render_statement`, `obconfig.render_ob_config`, and the Task 13 CLIs.
- Produces:
  - In `common.py` (host, stdlib only): `sh(*args, input: bytes | None = None, check=True) -> bytes`, `dexec(service: str, cmd: list[str], input: bytes | None = None) -> bytes` and `pipe(src: str, src_cmd: list[str], dst: str, dst_cmd: list[str]) -> None`. These play the qrexec/qvm-copy role. Also `wait_until(pred: Callable[[], bool], timeout_s: float, interval_s: float = 5) -> bool`.
  - **`vault.py` subcommands** (inside `op-vault`):
    - `init`: creates the identity key, plus `master.key` and `backup.key` via `onionbalance-config`. It prints JSON `{master, backup, identity_fpr}`.
    - `certify-content <pubkey-file>`
    - `sign-statement <current> <backup> <supersedes|none>` writes a clear-signed statement to stdout.
    - `export <master|backup>` writes the key bytes to stdout.
    - `rotate-backup` prints the new backup address.
  - **`op-admin` state** in `/home/op/`:
    - `inventory.json`: `{machine: {admin_onion, health_onion?}}`;
    - `ssh/<machine>_admin`, `ssh/<front>_inbox`;
    - `auth/<machine>.auth_private` (in the `ClientOnionAuthDir`);
    - `state/balancer_status` (`ok` or `compromised`).
    - `ssh_config` uses `ProxyCommand nc -X 5 -x 127.0.0.1:9050 %h %p`.
  - **`provision.py`** (host). It runs `vault init`, creates the content key in `op-sign`, and has the vault certify it. It then:
    - generates SSH keys and client-auth keypairs per machine in `op-admin`, plus the balancer→front health keypairs;
    - installs only public parts onto each machine's persistent volume, with `docker cp` simulating the provider console: `authorized_clients/*.auth`, `ssh/*.pub`, `content.gpg` and `master_address`;
    - installs the balancer's health private keys into `balancer:/var/lib/poc/health-client-auth`;
    - records the admin and health onion addresses into `inventory.json` after first boot;
    - copies the identity and content public keys and the first signed statement into `op-build`'s `site/static/`;
    - saves the identity public keyring into `reader:/home/reader/identity.gpg`.

    It pins each machine's SSH host key into `op-admin`'s `known_hosts`.

    It is idempotent: if the inventory exists, it does nothing. `--reset` tears down every PoC volume and provisions from scratch.
  - **`register_fronts.py [--rekey NAME|all] [--balancer balancer|balancer-b]`** (host). With `--rekey`, it first runs `docker restart` on the named front or on all of them. It then reads each front's `/run/onion/instance/hostname` over SSH via its admin onion, writes the target balancer's `fronts.json` and `config.yaml` over SSH, clears the re-added fronts from `dropped.json`, and restarts onionbalance.
  - **`reprovision_master.py --key master|backup [--target balancer|balancer-b] [--begin-planned-reboot]`** (host).
    - `--begin-planned-reboot` writes `state/planned_reboot` with the current time, then runs `docker restart <target>`.
    - The main action pipes `vault export` → `op-admin` → `ssh <target> 'umask 077; cat > /run/ob/master.key'`, then starts onionbalance.
    - With `--key master`, it **refuses** in two cases:
      - exit 3, message `balancer marked compromised; run move_address.py`, when `state/balancer_status` is `compromised`;
      - exit 4, message `no planned reboot in progress; unplanned loss = compromised`, when `state/planned_reboot` is missing or more than 600 s old.
    - The first provisioning after `provision.py` counts as a planned window.
  - **`publish.py --version N`** (host). It runs `op-build publish.py`, pipes the output to `op-sign`, which signs the posts and the bundle, then pipes the bundle to `op-admin`. For each front, it uploads `bundle-N.tar.part` with sftp, renames it to `bundle-N.tar`, then uploads the `.sig`.

- [ ] **Step 1: Write `check_operator.py`.** It runs `provision.py`, then `reprovision_master.py --key master` (inside the first planned window), `register_fronts.py` and `publish.py --version 1`, and asserts:
  - **(a)** the inventory has `front1`–`front4` and `balancer`;
  - **(b)** `ssh front1 true` works from `op-admin`; using `front1`'s key against `front2` is denied; and with `auth/front2.auth_private` moved away, connecting to `front2`'s admin onion fails;
  - **(c)** `ssh inbox@front1 true` is refused, while sftp put works;
  - **(d)** the balancer's `config.yaml` lists exactly the 4 current instance addresses;
  - **(e)** after `docker restart front2` and `register_fronts.py`, the config holds `front2`'s new address and not the old one;
  - **(f)** a reader fetch of the master descriptor (stem `HSFETCH` + `intro_auth_keys` with the master address) contains at least one intro point from each front's own descriptor;
  - **(g)** after the next slot, every front's `bundle_version` is 1.
- [ ] **Step 2: Run it to verify it fails.**
- [ ] **Step 3: Implement the images, `vault.py` and the runbooks to the behavior above.**
- [ ] **Step 4: Run it to verify it passes.** Record the intro-point count from (f) in `poc/results/intro_points.json`.

### Task 15: Reader, flood and rogue tools

**Files:**
- Create: `poc/reader/Dockerfile`, `poc/reader/measure.py`, `poc/flood/Dockerfile`, `poc/flood/flood.py`, `poc/rogue/entrypoint.py`, `poc/reader/tests/test_measure.py`, `poc/tests/integration/check_tools.py`
- Modify: `poc/compose.yaml`. Add:
  - `reader` (tor running 4 SocksPorts, 9050–9053, with a control port);
  - `flood` (profile `flood`, with `TOR_PROCESSES=8` tor clients);
  - `rogue` (profile `rogue`, built from the `front-test` target, entrypoint `poc/rogue/entrypoint.py`, tmpfs `/run/onion`).

**Interfaces:**
- Consumes: `stats.Attempt`, `stats.summarize`, `markers.txt`.
- Produces:
  - **`measure.py`.** Signature: `measure.py --target ADDR --path / --attempts N --concurrency C --timeout 60 --markers /opt/markers.txt [--newnym-every 10]`. It writes `Summary.to_dict()` JSON to stdout.
    - Each attempt uses a unique SOCKS username/password for isolation, from `make_isolation_creds(n) -> list[tuple[str, str]]`.
    - Success means the body contains a marker within `--timeout`.
    - Every 10 attempts it sends `SIGNAL NEWNYM` to clear client circuit and descriptor state.
  - **`flood.py`.** Signature: `flood.py --mode intro|http --target ADDR[,ADDR…] --rate R --duration S`. Every 10 s it prints a JSON line `{"t", "attempted", "achieved_rate", "server_closed"}`.
    - `intro` mode: each attempt is a new isolated SOCKS connection that closes right after connecting or timing out, so it forces a new introduction.
    - `http` mode: it keeps 50 isolated circuits open and sends `GET /` over them at total rate R. `server_closed` counts the connections the far side closed.
  - **`rogue/entrypoint.py`** has two modes:
    - `ROGUE_MODE=front-clone`: expects `/run/onion/instance/hs_ed25519_secret_key` (and the public key and hostname) to be piped in by the scenario, serves a page containing `ROGUE`, and runs tor-public with that key.
    - `ROGUE_MODE=master-hijack`: expects `/run/ob/master.key` (the old master) plus `/srv/forged/address.txt.asc`. It runs its own instance onion serving the forged statement, and Onionbalance publishing the old master address pointing only at that instance.

- [ ] **Step 1: Write the failing tests.** `test_isolation_creds_unique` (1000 unique), and `test_marker_detection` (queue body → ok; unrelated body → not ok). Then write `check_tools.py`, which asserts:
  - **(a)** a 5-attempt `measure.py` against `front1` succeeds ≥ 4/5;
  - **(b)** a 30 s `flood.py --mode intro --rate 5` reports `achieved_rate` within ±20% of 5;
  - **(c)** `rogue` in `front-clone` mode, given `front2`'s piped key, reports the same hostname as `front2`.
- [ ] **Step 2: Run them to verify they fail.**
- [ ] **Step 3: Implement the three tools to the behavior above.**
- [ ] **Step 4: Run them to verify they pass.**

### Task 16: Scenario harness, and scenarios 9 (leaks) and 8 (content pipeline)

**Files:**
- Create: `poc/scenarios/harness.py`, `poc/scenarios/s9_leaks.py`, `poc/scenarios/s8_content.py`

**Interfaces:**
- Consumes: `runbooks/common.py`, `fetch_past_captcha`, `thresholds`, `stats`.
- Produces, in `harness.py` (host, stdlib only):
  - `scenario(name: str)`: a context manager that catches exceptions as FAIL, prints `PASS <name>` or `FAIL <name>: <reason>`, writes `poc/results/<name>.json` with `{passed, data, started, finished}`, and sets the exit code.
  - `measure(target, attempts=50, concurrency=5) -> Summary`, which runs `reader measure.py`.
  - `start_flood(mode, targets, rate) -> Popen` and `stop_flood(p) -> list[dict]`.
  - `front_addrs() -> dict[str, str]`, `master_addr() -> str` and `master_intro_points() -> set[str]`.
  - `dropped() -> list[dict]`, which reads `balancer:/run/ob/dropped.json`.
  - `wait_next_slot()`, which sleeps until the next 300 s boundary plus 30 s.

- [ ] **Step 1: Write `s9_leaks.py`.** It runs `publish.py` up to the build; `find_site_leaks` on the output must be `[]`, and all tar mtimes must equal the SDE. It then plants `site/static/backup/hs_ed25519_secret_key`, which must exit 2 with no bundle written. It plants a PEM block in a post, with the same result. It removes both plants afterwards.
- [ ] **Step 2: Write `s8_content.py`.** Starting from version N:
  - Run `publish.py --version N+1` with new marker text. Before the slot, every front still serves the old text (via `fetch_past_captcha` per instance address). After `wait_next_slot()`, all 4 serve the new text and `/status` shows `bundle_version == N+1`.
  - These uploads must each end up in `inbox/rejected/` with a reason:
    - an unsigned bundle;
    - a one-byte-tampered bundle;
    - a bundle of version N (rollback);
    - a bundle signed by another key.
  - On `front1`, a search with leakcheck plus `find /var/lib/poc /home -name '*_admin' -o -name '*.auth_private'` finds no private keys for other machines. A connection attempt from `front1` to `front2`'s admin onion fails.
- [ ] **Step 3: Run both and make them pass.** Run `python3 poc/scenarios/s9_leaks.py && python3 poc/scenarios/s8_content.py`. Expected: `PASS s9_leaks`, `PASS s8_content`.

### Task 17: Scenario 1 (baseline), break level L, then the owner checkpoint

**Files:**
- Create: `poc/scenarios/s1_baseline.py`, `poc/scenarios/s1b_break_level.py`

**Interfaces:**
- Produces:
  - `poc/results/s1_baseline.json`: data `{summary: Summary, intro_points_total, intro_points_by_front: {front: n}}`.
  - `poc/results/break_level.json`: data `{tor_layer_L: float, web_layer_L: float, per_rate: [...]}`.

- [ ] **Step 1: Write `s1_baseline.py`.** It takes 50 attempts against the master address with no flood. It passes when success ≥ `PASS_SUCCESS_MIN`, `fetch_past_captcha(master, "/")` returns the index, and every front contributes ≥ 1 intro point to `master_intro_points()`. It records the totals.
- [ ] **Step 2: Write `s1b_break_level.py`.** It recreates `front1` with `FRONT_TARGET=front-test`, `ENDGAME_FILTER=off`, `INTRO_DOS=0`, `POW_QUEUE=0` and `VANGUARDS=0`, and targets `front1`'s **instance address**. For each layer, it runs `find_break_level`, where each `measure_at(rate)` does a 120 s flood warm-up and then 30 attempts while the flood continues. The start rate is 1/s for `intro` and 10/s for `http`. It also records `docker stats --no-stream` CPU at each step, and flags `host_saturated: true` if total CPU exceeds 90%. Afterwards it restores `front1` to the `front` target with every defense on and runs `register_fronts.py --rekey front1`.
- [ ] **Step 3: Run both.** Run `python3 poc/scenarios/s1_baseline.py && python3 poc/scenarios/s1b_break_level.py`. Expected: `PASS s1_baseline` and `PASS s1b_break_level`. L is measured, so it passes unless `BreakLevelNotFound` is raised.
- [ ] **Step 4: CHECKPOINT — stop.** Show the owner the success rate and median from `s1_baseline.json`, both L values, the intro-point counts and any `host_saturated` flags from `break_level.json`. Don't start Task 18 until the owner says to continue.

### Task 18: Scenarios 2 (web-layer flood) and 3 (Tor-layer flood and defense selection)

**Files:**
- Create: `poc/scenarios/s2_web_flood.py`, `poc/scenarios/s3_tor_flood.py`

**Interfaces:**
- Consumes: `break_level.json`, `s1_baseline.json`, `stats.flood_passes`, `stats.defense_helps`, `stats.vanguards_acceptable`.
- Produces: `poc/results/s3_defenses.json`, with data `{intro_dos: keep|drop, pow_queue: keep|drop, vanguards: keep|drop, configs: {name: Summary}}`.

- [ ] **Step 1: Write `s2_web_flood.py`.** It runs an `http` flood at `FLOOD_MULTIPLIER × web_layer_L` against the master address, with 120 s of warm-up, then 50 attempts. It passes when `flood_passes(under, baseline)`, `server_closed` > 0 summed over the flood output, and `dropped() == []`.
- [ ] **Step 2: Write `s3_tor_flood.py`.** It runs an `intro` flood at `FLOOD_MULTIPLIER × tor_layer_L`, split evenly over the master and the 4 instance addresses.
  - Measure 100 attempts for each config, recreating all fronts and re-registering them before each one:
    - `all_on` (`INTRO_DOS=1 POW_QUEUE=1 VANGUARDS=1`);
    - `no_intro_dos`;
    - `no_pow`;
    - `no_vanguards`.
  - Decide:
    - intro DoS is `keep` iff `defense_helps(all_on, no_intro_dos)`;
    - PoW is `keep` iff `defense_helps(all_on, no_pow)`;
    - vanguards are `keep` iff `vanguards_acceptable(all_on, no_vanguards)`.
  - Then build the chosen config, measure 100 attempts, and pass when that run meets `flood_passes(chosen, baseline)` and `dropped() == []` after every config.
- [ ] **Step 3: Run both.** Expected: `PASS` for each, or `FAIL` with numbers. On `FAIL`, record the result and report it to the owner. Don't tune the thresholds.

### Task 19: Scenario 4 (front seizure)

**Files:**
- Create: `poc/scenarios/s4_seizure.py`

**Interfaces:**
- Consumes: `leakcheck.find_secrets`, `harness.measure`, `vault export master` (to compare bytes).

- [ ] **Step 1: Write `s4_seizure.py`.**
  1. Before the kill, read `front3`'s KEY from `secrets.conf` and its instance secret key bytes.
  2. Run `docker kill front3`, then take 50 attempts on the master address within the next 5 minutes. They must meet `flood_passes(summary, baseline)`; that is, staying within the baseline range uses the same rule.
  3. Inspect everything `front3` wrote at runtime: `docker diff front3` paths, extracted with `docker cp`, plus a tar of volume `front3-persist` made by a throwaway `poc-base` container.
  4. Run `find_secrets` on it. The only allowed findings are under `/var/lib/poc/tor-admin/`, `/var/lib/poc/admin-onion/`, `/var/lib/poc/health-onion/` and `/etc/ssh/ssh_host_*`.
  5. These must all be absent: the master key bytes, the KEY value, the instance secret key bytes, any `*.auth_private` file, any operator private key, and any `access.log*`. Any non-empty file under `/var/log` that isn't also in a fresh, never-started container of the same image counts as a failure.
  6. Restore with `docker start front3` and `register_fronts.py --rekey front3`.
- [ ] **Step 2: Run it and make it pass.** Expected: `PASS s4_seizure`.

### Task 20: Scenario 5 (stolen front key, with the real front present and then gone)

**Files:**
- Create: `poc/scenarios/s5_stolen_key.py`

**Interfaces:**
- Consumes: `harness.dropped`, `harness.master_intro_points`, `rogue` `front-clone` mode, `register_fronts.py --rekey`.

- [ ] **Step 1: Write `s5_stolen_key.py`.** It runs two parts.

  **Part A (front present).**
  1. Pipe `front2`'s `/run/onion/instance/*` into `rogue` (front-clone), which simulates a live RAM copy, then start `rogue` and note t0.
  2. Within `DETECT_DROP_MAX_S`:
     - `dropped()` contains `front2`, with reason `DROP_SELF_REPORTED_MISMATCH` or `DROP_UNREPORTED_INTRO_POINTS`;
     - `master_intro_points()` contains none of the rogue's intro points.
  3. Record the time to drop.
  4. Stop `rogue`, run `register_fronts.py --rekey front2`, and check that `master_intro_points()` again includes `front2`'s points.

  **Part B (front gone).** Same as Part A, except `docker stop front2` happens before `rogue` starts, and the reason must be `DROP_UNREPORTED_INTRO_POINTS`. Afterwards, start and re-key `front2` again.

  The scenario passes when both parts pass. It records `{part_a_s, part_b_s}`.
- [ ] **Step 2: Run it and make it pass.** Expected: `PASS s5_stolen_key`.

### Task 21: Scenarios 6 (balancer loss) and 7 (address move and forged statement)

**Files:**
- Create: `poc/runbooks/watch_balancer.py`, `poc/runbooks/move_address.py`, `poc/scenarios/s6_balancer_loss.py`, `poc/scenarios/s7_address_move.py`

**Interfaces:**
- Consumes: `reprovision_master.py`, `register_fronts.py`, `publish.py`, the `vault.py` subcommands, `statement.verify_statement`, and the `rogue` master-hijack mode.
- Produces:
  - **`watch_balancer.py --admin-timeout 180 --republish-timeout <3 × observed>`.** It polls every 15 s: `ssh balancer true` via `op-admin`, and the master descriptor's revision counter via `op-admin`'s tor.
    - Exit 0 means healthy for one run of `--duration`.
    - Exit 3 means LOSS. It prints `LOSS: admin unreachable 180s` or `LOSS: master descriptor not republished` and writes `compromised` to `state/balancer_status`.
    - Measure the normal republish interval in this task, then set `--republish-timeout` to 3 × that interval and record it in `poc/results/s6_balancer_loss.json`.
  - **`move_address.py --confirmed`.** Without `--confirmed`, it refuses with exit 2. With it, it:
    1. starts `balancer-b` (`--profile move`) and runs `reprovision_master.py --key backup --target balancer-b`;
    2. rewrites every front's `master_address` to the backup address over SSH, then runs `register_fronts.py --rekey all --balancer balancer-b`;
    3. runs `vault rotate-backup`;
    4. runs `vault sign-statement <old backup> <new backup> <old master>` and places the result in `op-build`'s `site/static/address.txt.asc`;
    5. runs `publish.py --version N+1`;
    6. writes the new inventory.

- [ ] **Step 1: Write `s6_balancer_loss.py`.**
  - **Planned:** `reprovision_master.py --key master --begin-planned-reboot`. 20 attempts across the restart window must meet `flood_passes` against the baseline.
  - **Window expiry:** after `docker restart balancer` without opening a window, `reprovision_master.py --key master` must exit 4.
  - **Unplanned:** `docker kill balancer`.
    - 10 attempts on the master address right afterwards must meet `flood_passes`, because the cached descriptor is still valid.
    - `watch_balancer.py` must exit 3 within `ADMIN_TIMEOUT_S_POC + 60` s.
    - After `docker start balancer`, `reprovision_master.py --key master --begin-planned-reboot` must still exit 3 with the "compromised" message.
- [ ] **Step 2: Write `s7_address_move.py`.**
  1. Run `move_address.py --confirmed`, then `wait_next_slot()`.
  2. The reader fetches `/address.txt.asc` through the **new** master address with `fetch_past_captcha`. `verify_statement` against the reader's saved `identity.gpg` must show `current` equal to the new address and `supersedes` equal to the old master.
  3. **Hijack:** pipe the old master key, plus a statement claiming `current: <rogue addr>` and signed by a fresh attacker key, into `rogue` (master-hijack). The reader fetches `/address.txt.asc` through the **old** master address, and `verify_statement` must raise.
  4. `master_intro_points()` for the new address must include points from all 4 fronts.
- [ ] **Step 3: Run both and make them pass.** Run `python3 poc/scenarios/s6_balancer_loss.py && python3 poc/scenarios/s7_address_move.py`. Expected: both `PASS`. Afterwards, `provision.py --reset` (Task 14) returns the PoC to a single balancer on a fresh master.

### Task 22: Run everything, write the summary, final verification

**Files:**
- Create: `poc/scenarios/run_all.py`, `poc/scenarios/summary.py`

**Interfaces:**
- Produces:
  - **`run_all.py [--past-checkpoint]`.** It runs, in order: check scripts → s9 → s8 → s1 → s1b → (stop unless `--past-checkpoint`) → s2 → s3 → s4 → s5 → s6 → s7.
    - Before the checkpoint stop, it prints exactly `CHECKPOINT: show the owner poc/results/s1_baseline.json and poc/results/break_level.json, then rerun with --past-checkpoint`.
    - It exits non-zero if any scenario fails, and keeps running the remaining scenarios after a failure.
  - **`summary.py`.** It writes `poc/results/SUMMARY.md`: one table row per scenario (name, PASS/FAIL, key numbers), the `s3_defenses.json` decisions, the intro-point count, the time-to-drop values, the versions from `versions.txt`, and the audit note's open item (signed-archive comparison pending).

- [ ] **Step 1: Write both scripts to the behavior above.**
- [ ] **Step 2: Run the full suite.** Run `python3 poc/scenarios/run_all.py --past-checkpoint && python3 poc/scenarios/summary.py`. Expected: every line `PASS`, and `SUMMARY.md` written. Report any `FAIL` to the owner with its numbers. Don't loosen a threshold.
- [ ] **Step 3: Verify the global constraints.**
  - `git rev-list --all | wc -l` → `0`.
  - `git status --short` shows nothing staged beyond the pre-existing `README.md` and `assets/icon.svg`.
  - `grep -rIl '^Bridge ' poc/` → nothing.
  - `python3 poc/endgame/check_audit.py` → `PASS`.
  - The full lib suite passes.
