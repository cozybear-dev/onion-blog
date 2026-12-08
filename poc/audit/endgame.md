# EndGame V3 Audit Note (PoC)

- **Upstream repository:** `https://github.com/akshzyx/EndGame`
- **Pinned commit:** `c052a294b0d6bd3169c7cafdb43a89da1582de9d` (`poc/endgame/PINNED_COMMIT`)
- **Fetch method:** Cloned exclusively over `egress` Tor SOCKS5 (`socks5h://127.0.0.1:9050`) using `poc-tools`; no code from `poc/endgame/upstream/` was executed.
- **Audit scope:** Line-by-line review of every kept EndGame file (`lua/`, `resty/`, `nginx.conf`, `site.conf`, `naxsi_*.rules`, `sourcecode/captcha-source/`, reference configs), static read-only inspection of upstream installer scripts (`setup.sh`, `startup.sh`, `getdependencies.sh`, `nginx-update.sh`, `aptpreferences`, `repokeys`, `dependencies`), upstream hash verification of pure-Lua dependencies, and RustSec advisory audit of `Cargo.lock`.

---

## Kept files (line-by-line audit)

Every file under `poc/endgame/kept/` is listed below with its SHA-256, purpose, line-by-line findings, and disposition (`keep` / `modify` / `drop`) for Task 10–11.

| Path | SHA-256 | Purpose | Findings | Verdict |
|---|---|---|---|---|
| `endgame.config` | `8d8ea4ad777ce061ff605f914e34b5daa58a991c6c292a1bdb045e179a13adf8` | Read-only configuration reference for defaults (`REQUESTRATELIMIT=8`, `STREAMRATELIMIT=10`, `SESSION_LENGTH=43200`, 8-char `SALT`). | Contains Dread onion addresses (`dreadytofatroptsdj6io7l3xptbet6onoyno2yv7jicoxknyazubrad.onion`, `biblemeowimkh3utujmhm6oh2oeb3ubjw2lpgeq3lahrfr2l6ev6zgyd.onion`), default `KEY="encryption_key"`, and Dread branding base64 logos. Never source or copy into images; reference only. | `keep` (reference only) |
| `limits.conf` | `2fe37b8e44b79cb05081576d152b9e847bc88a785e79dba1d1c08ba877339295` | Read-only reference for PAM `nofile` limits and `* soft/hard core 0` (disable core dumps). | Benign host-level reference; cannot be applied inside unprivileged Docker containers. Useful for production VPS hardening. | `keep` (reference only) |
| `lua/cap.lua` | `9120d45097701415cdeb84d24296b0de160a964aca5e73884168dfb5385548e0` | Core EndGame nginx `access_by_lua_file` filter: validates request headers, manages `dcap` encrypted cookie (`queue` -> `cap_not_solved` -> `captcha_solved`), blacklists abusive cookies in `ngx.shared.blocked_cookies`, and invokes `kill_circuit`. | No backdoors, no `os.execute`/`io.popen`/`loadstring`, no external calls. Key findings: (1) Lines 10/12/32 have template placeholders (`salt1234`, `sessionconfigvalue`, `masterkeymasterkeymasterkey`) that Task 11 must load from tmpfs `/run/onion/endgame/secrets.conf` instead of baking on disk. (2) Line 158 concatenates `ngx.var.http_host` without `nil` guard (HTTP/1.0 missing `Host` triggers Lua 500 instead of 444); guard with `tostring(...)`. (3) Line 81 derives `cookie_token` from `resty.random.token(32)`, which uses Lua `math.random` seeded with only 32 bits from `RAND_bytes(4)` (acceptable for PoC with per-boot `master_key`; production should switch to `random.bytes(32)`). (4) Lines 203–235 contain a commented-out `dcapset` query-param bypass — keep removed. (5) Lines 317–324 (`captcha_solved`) check only expiry + `blocked_cookies`, not `pa` (making cookies mintable; see `## Cookie scheme`). | `modify` |
| `naxsi_core.rules` | `8e1afadda6d72926df69014b380a981d134407c49e883987a01e90b512eba4d2` | NAXSI WAF core rules (SQLi/RFI/traversal/XSS/evasion). | Standard NAXSI ruleset; no executable code. Unused because `libnginx-mod-http-naxsi` is not packaged in Debian 13 and the static blog takes no user input. | `drop` |
| `naxsi_whitelist.rules` | `866147390cf603a152f0a4cfce1ba13a637c90438672ed7ffdfca406ef6932b0` | NAXSI WAF whitelist overrides (9 `BasicRule` lines). | Unused because NAXSI is dropped. | `drop` |
| `nginx.conf` | `0dec41e0d95a946a20d97db245ca717ac62e4884e01265ba90d807f0dfb3bfc1` | Main nginx configuration template (`worker_processes`, `lua_shared_dict blocked_cookies 250M`, timeouts, gzip, `include sites-enabled/*`). | Must modify for Task 11: (1) Line 59 enables disk `access_log /var/log/nginx/access.log;` — **must change to `access_log off;`** and route `error_log` to `/run/onion/` (tmpfs). (2) Lines 4–8 load modules from non-standard `modules/modules/*.so` including `naxsi` and unused `echo` — replace with Debian 13 `include /etc/nginx/modules-enabled/*.conf;` (ndk, lua, headers-more). (3) Line 64 includes `naxsi_core.rules` — remove. (4) Line 67 has minor typo `application/xm`. | `modify` |
| `resty/cap_d.css` | `d2e9d618739a4c756fc04a826dec0e14589fd1fb4d39c6dbc3b29cd0ef03d70b` | Stylesheet for captcha page: embedded base64 WOFF2 Roboto font, pure-CSS 60s countdown timer, `:focus ~ .image` zoom styling. | Zero JavaScript, zero external URLs. Contains placeholders `HEXCOLOR`, `HEXCOLORDARK`, `SQUARELOGO`, `NETWORKLOGO` — Task 11 fills with generic throwaway PoC values (no Dread logos). | `modify` |
| `resty/caphtml.lua` | `2199c9386e592467268a0326613c981796b827387b115ffbcdb1ce25f7bf78e2` | Renders captcha HTML form, enforces 3-strike return to queue (`cookdata[6] == "3"`), loads challenge from `challenge.lua`, sets `cap_not_solved` cookie and blacklists prior cookie for 120s. | Zero JavaScript, zero external URLs, no unsafe user-input interpolation (`caperror` is only hardcoded literals from `cap.lua`). Operational notes: (1) `pcall(require, "challenge")` caches `challenge.lua` per worker until reload; `challengeArray[0..49]` matches `main.rs`. (2) Line 72 does `tonumber(cookdata[6] + 1)` — ensure `cookdata[6]` is present or guard `(tonumber(cookdata[6]) or 0) + 1`. (3) Contains branding placeholders `FAVICON`, `SITENAME`, `SITETAGLINE`, `SITESINCE` — Task 11 fills with generic throwaway PoC values. | `modify` |
| `resty/queue.html` | `de895ec3697d4b49aa28894d74af94a28b6c23ab995a996d55edad6d0e58b947` | Self-contained HTML + inline CSS queue waiting page (paired with `Refresh: <5..20>` header). | Zero JavaScript, zero external URLs. Contains placeholders `SITENAME`, `FAVICON`, `SQUARELOGO`, `HEXCOLOR`, `HEXCOLORDARK` — Task 11 fills with generic throwaway PoC values. | `modify` |
| `site.conf` | `9852e5f47a68067e2ba72befa126a7d5b774f3d08cb414f70eb06f9f522d7d95` | Virtual host config: `init_by_lua_block` (`allowed_hosts`, `in_array`, `split`, `calc_circuit`, `kill_circuit`), per-circuit & per-cookie `limit_req_zone`, `@ratelimit`, `/waf`, `@502`, `/kill`, `location /`. | Must modify for Task 11: (1) Replace `upstream tor` / `proxy_cache` / `proxy_pass http://backendurl` with local static root `root /var/lib/poc/site/current;`. (2) Strip all `#i2pconfig` / `--i2pconfig` lines and `@502` I2P text, and drop NAXSI `SecRulesEnabled`/`/waf`. (3) Change `listen unix:/var/run/nginx1 proxy_protocol` to `listen 127.0.0.1:8080 proxy_protocol; allow 127.0.0.1; deny all;`. (4) Redirect all `error_log` paths from `/var/log/nginx/` to `/run/onion/` (tmpfs) and keep `access_log off;`. (5) **Bug in `calc_circuit` (lines 42–71):** `split(proxyheaderip, ":")` breaks if Tor exports an RFC 5952 zero-compressed IPv6 address (`fc00:dead:beef:4dad::1` has only 5 non-empty fields so `cg[6]` is `nil`); expand compressed IPv6 properly in Task 11. (6) `kill_circuit` (lines 73–116) uses `unix:/etc/tor/c1` + hardcoded `"torauthpassword"` — adapt to `127.0.0.1:9051` with Tor cookie authentication (or per-boot control password on tmpfs). | `modify` |
| `sourcecode/captcha-source/Cargo.lock` | `6062765b4355a0fdbf7f0964452dd6056bd2f3dab57ee4f1a744dbc1488e50d0` | Locked dependency graph (92 packages: `captcha` + 91 crates) generated by `fetch.sh` and vendored into `poc/endgame/vendor/`. | Checksum-verified by Cargo; audited against RustSec advisory-db (`8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8`): 0 vulnerabilities, 2 non-reachable `unsound` advisories, 4 `unmaintained` notices (see `## Third-party components`). | `keep` |
| `sourcecode/captcha-source/Cargo.toml` | `5154cfa5c8d37f6808ec7f49c08956a0e6f030f9e826343c985490d1c2e97076` | Rust manifest for `captcha` generator binary (6 direct crates: `base64`, `image`, `imageproc`, `rand`, `rusttype`, `webp`). | Lines 14–15 contain `[build] target = "x86_64-unknown-linux-musl"` which Cargo ignores with a harmless warning (`unused manifest key: build`), allowing native offline builds on Debian 13 (arm64/amd64) without patching. | `keep` |
| `sourcecode/captcha-source/rustbuild.sh` | `9d64afea862f7170b54fabafef2ce2ae2812d1e36dece77dace6ee8d6f2b2adc` | Upstream helper script invoking `cargo build --release --target=x86_64-unknown-linux-musl`. | Never executed. Replaced by `cargo build --offline --frozen --release` in Task 11 Dockerfile. | `drop` |
| `sourcecode/captcha-source/rustsetup.sh` | `627547dce37b6cb9d16522a1c77691314c475b8883873241e57cfc3e01968454` | Upstream helper script piping `curl https://sh.rustup.rs \| sh` and installing `musl-gcc`. | Never executed (untrusted curl-pipe-sh, clearnet). Replaced by Debian 13 `cargo`/`rustc`. | `drop` |
| `sourcecode/captcha-source/src/font.ttf` | `41fd7ccc82375e2a1e47f0cc2c941c14d7c99ba2f57cf69c9f738d07fb257686` | TrueType font (`\x00\x01\x00\x00` SFNT, 107,848 bytes) embedded at compile time by `main.rs`. | Stock EndGame PoC captcha font (per §7.1); swap with fresh fonts on anonymous workstation for production. | `keep` |
| `sourcecode/captcha-source/src/main.rs` | `0583a78a0749386a8ce2b83f0aa83186f165a7843d3e96f6f0eb4607ed323d8f` | Standalone Rust captcha generator: renders 50 160×160 WebP challenges + CSS `calc(...)` rules and writes `challenge.lua` in CWD. | No `unsafe`, no network I/O, no subprocess execution, processes zero untrusted input. Minor notes: (1) Line 34 `fs::write("challenge.lua", ...)` truncates non-atomically — Task 11 should run `captcha` in a temp directory and atomically `mv challenge.lua` into `/etc/nginx/resty/challenge.lua` to prevent read races. (2) `blend()` (lines 409–437) computes unused blend intermediates and returns `src` directly (harmless compiler warnings). | `keep` |
| `sourcecode/captcha-source/src/plain.ttf` | `0c11f6ba8c9ad9ad439f0b54ff4a388617e6ed4287ff6bcd8944726804e9ed09` | Second TrueType font (`\x00\x01\x00\x00` SFNT, 100,736 bytes) embedded at compile time by `main.rs`. | Stock EndGame PoC captcha font (per §7.1); swap with fresh fonts on anonymous workstation for production. | `keep` |
| `sysctl.conf` | `d1bf1973414929ecbe717d34c0d97b3ca0cc69bc5d2bae1ab398b9552b9e7b12` | Read-only reference for Linux TCP/BBR and kernel hardening sysctls. | Cannot be applied inside unprivileged Docker containers; useful production VPS host reference. | `keep` (reference only) |
| `torrc` | `efb113100cad4b0930bb0d62adb9f23102fe78c0629dd63a06d794ca225c2bdd` | Read-only reference for front Tor hidden service settings. | Reference values for Task 10: `HiddenServiceMaxStreams 10` (`STREAMRATELIMIT` from `endgame.config`), `HiddenServiceMaxStreamsCloseCircuit 1`, `HiddenServiceNumIntroductionPoints 3`, `HiddenServiceExportCircuitID haproxy`, `HiddenServiceEnableIntroDoSRatePerSec 30`, `HiddenServiceEnableIntroDoSBurstPerSec 120`, `AvoidDiskWrites 1`. Do NOT copy line 30 (`ControlPort unix:/etc/tor/c1 WorldWritable`) or lines 40–42 (`NumEntryGuards 4`, `NumPrimaryGuards 18`, `NumDirectoryGuards 9`, which weaken guard anonymity). | `keep` (reference only) |

---

## Cookie scheme

**`mintable: yes`**

### Why it is mintable

In `kept/lua/cap.lua` (lines 317–324), a `GET` request carrying a `dcap` cookie with state `captcha_solved` is accepted if and only if:

1. The HTTP request satisfies the pre-checks (lines 157–199):
   - `Host` header is listed in `allowed_hosts`;
   - `request_method` is `GET` (or `POST` with non-empty `Referer`);
   - `User-Agent` header is present (non-empty);
   - `dcap` cookie value matches `^([A-Za-z0-9+/=]+)$`;
   - `dcap` value is not present in `ngx.shared.blocked_cookies`.
2. `decrypt(dcap)` succeeds using the front's `master_key` and `salt`.
3. Splitting the decrypted plaintext on `|` (`split(plaintext, "|")`, which uses `([^|]+)` and skips empty segments) yields:
   - `cookdata[1]`: non-empty random token (no `|` characters, e.g., 16 hex chars);
   - `cookdata[2] == "captcha_solved"`;
   - `tonumber(cookdata[3]) + session_timeout >= ngx.now()` (Unix epoch seconds).

Critically, `cap.lua` does **not** check `pa` (`proxy_protocol_addr` / Tor circuit ID) for `captcha_solved` cookies (only `queue` on line 291 and `POST` `cap_not_solved` on line 403 check `pa`), and stores **no** server-side session allowlist (only the `blocked_cookies` denylist). Therefore any test harness that can read a front's per-boot `/run/onion/endgame/secrets.conf` can deterministically mint a valid `dcap` cookie without solving a captcha or adding any bypass to the `front` image.

### Exact minting algorithm

Let the front's per-boot tmpfs file `/run/onion/endgame/secrets.conf` (mode `600`, generated at boot in Task 11) supply:
- `KEY`: random hex string (e.g., `secrets.token_hex(32)` -> 64 hex chars),
- `SALT`: **exact 8-byte ASCII string** (required by `resty.aes`: `if salt and #salt ~= 8 then return nil, "salt must be 8 characters or nil"` — e.g., `secrets.token_hex(4)` -> 8 hex chars),
- and optionally `MASTER_KEY` (64 lowercase hex chars = 32 raw bytes) derived from `KEY` and `SALT` (or generated directly, since `cap.lua` only uses `master_key` and `salt`).

If `MASTER_KEY` is derived from `KEY` and `SALT` per `setup.sh` line 52 / `cap.lua` lines 29–31:

```python
master_key = hashlib.pbkdf2_hmac(
    "sha256",
    KEY.encode("ascii"),
    SALT.encode("ascii"),
    2_000_000,
    dklen=32,
)
```

(Note: Task 11 may compute `MASTER_KEY` once at boot and write `KEY`, `SALT`, and `MASTER_KEY` into `/run/onion/endgame/secrets.conf` so neither nginx nor `endgame_cookie.py` has to repeat 2M PBKDF2 iterations on every request.)

Given `master_key` (32 raw bytes) and `salt` (8 raw ASCII bytes):

1. **Per-cookie token (32 bytes):**
   `cookie_token = os.urandom(32)` (in `cap.lua`, `SHA256(random.token(32))`; any 32 random bytes work and ensure the minted cookie is unique and never collides with `blocked_cookies`).
2. **Per-cookie derived key (32 bytes):**
   `derived_key = hmac.new(master_key, cookie_token, hashlib.sha256).digest()`
3. **OpenSSL `EVP_BytesToKey` key + IV derivation** (matching `aes:new(derived_key, salt, aes.cipher(256, "gcm"), aes.hash.sha256, 1, 12)` in `resty/aes.lua` lines 182–207, verified byte-for-byte against Debian 13 `libcrypto.so.3` `EVP_BytesToKey`):
   - `aes_key = hashlib.sha256(derived_key + salt).digest()` (32 bytes = AES-256 key)
   - `iv = hashlib.sha256(aes_key + derived_key + salt).digest()[:12]` (12 bytes = GCM nonce)
4. **Plaintext construction:**
   `plaintext = f"{secrets.token_hex(8)}|captcha_solved|{int(time.time())}|no_proxy|000000|0".encode("ascii")`
   (6 pipe-separated fields matching `cap.lua` lines 413–417, so even if the session later expires, `caphtml.lua` line 72 `cookdata[6] + 1` remains well-defined.)
5. **AES-256-GCM encryption** (no AAD, 16-byte authentication tag):
   `ct_and_tag = AESGCM(aes_key).encrypt(iv, plaintext, associated_data=None)`
   where `ciphertext = ct_and_tag[:-16]` and `tag = ct_and_tag[-16:]`.
6. **Cookie encoding:**
   `dcap = base64.b64encode(cookie_token + ciphertext + tag).decode("ascii")`
   (Standard Base64 with `=` padding, matching `cap.lua` line 188 `^([A-Za-z0-9+/=]+)$`.)
7. **HTTP request requirements:**
   Send `GET <path>` over Tor with:
   - `Host: <onion_address>` (in `allowed_hosts`),
   - `User-Agent: Mozilla/5.0` (any non-empty string),
   - `Cookie: dcap=<dcap>`.

---

## Markers

Recorded verbatim in `poc/endgame/markers.txt`:

- **`queue:`** `You have been placed in a queue, awaiting forwarding to the platform.`
  - Source: `kept/resty/queue.html` line 1 (independent of `SITENAME` branding substitution).
  - Secondary queue indicators: `<title>SITENAME Access Queue</title>`, `class=queue-graphic`, HTTP `Refresh` response header (5–20 seconds).
- **`captcha:`** `<title>DDOS Protection</title>`
  - Source: `kept/resty/caphtml.lua` line 97 (present on every captcha render, including after a wrong-answer retry when `caperror ~= nil`).
  - Secondary captcha indicators: `<form class="ddos_form slide-left-ani" method="post">`, `Select each text box and enter the letter or number you see within the circle below.` (shown on first attempt when `caperror == nil`).

---

## nginx + Lua source

Evaluated in the plan's strict order of preference (Debian 13 packages -> OpenResty signed apt repo -> pinned upstream tags) on Debian 13 (`trixie`, `arm64`, queried over `egress` Tor SOCKS5):

### Decision

1. **nginx, Lua module, NDK, headers-more, core Lua runtime — Option 1 (Debian 13 packages):**
   All native nginx binaries and C modules come directly from signed Debian 13 repositories (no custom nginx C build required):
   - `nginx` (`1.26.3-3+deb13u11`, `trixie-security/main`)
   - `libnginx-mod-http-lua` (`1:0.10.28-2`, `trixie/main`, built against OpenResty's LuaJIT2 `libluajit-5.1-2`)
   - `libnginx-mod-http-ndk` (`1:0.3.4-2`, `trixie/main`)
   - `libnginx-mod-http-headers-more-filter` (`1:0.38-2`, `trixie/main`, provides `more_clear_headers` used in `site.conf`)
   - `lua-resty-core` (`0.1.31-1`, `trixie/main`)
   - `lua-resty-lrucache` (`0.15-2`, `trixie/main`)
   - `libnginx-mod-http-echo` (`1:0.63-7`) is available in Debian 13 but **not needed** (`echo` directives are never used in `nginx.conf` or `site.conf`).

2. **NAXSI WAF — Dropped:**
   - `libnginx-mod-http-naxsi` is **not packaged in Debian 13** (nor provided by OpenResty's apt repo).
   - Per Design §7.1 and Task 9 Step 4: **drop naxsi**. The blog is a static Hugo site that accepts no user input, and `cap.lua` already enforces `GET`/`POST`-only, `Host` allowlist, `User-Agent`, `Referer`, and strict Base64 cookie syntax.
   - `naxsi_core.rules`, `naxsi_whitelist.rules`, `SecRulesEnabled`, and `location /waf` are omitted from Task 11's nginx config.

3. **Pure-Lua `resty/*` helper modules required by `cap.lua` — Option 3 (pinned upstream release tags/commits, fetched over Tor into `poc/endgame/vendor-lua/resty/`):**
   - Debian 13 packages `lua-nginx-string` (`0.11-1`, dated 2018-04-24) and `lua-nginx-cookie` (`0.1.0-1.1`, dated 2021-01-07) install under `/usr/share/lua/5.1/nginx/` and are too old for EndGame V3: `lua-nginx-string 0.11` lacks AES-256-GCM support (added in `v0.14`, required by `cap.lua` line 83), and `lua-nginx-cookie 0.1.0` lacks `SameSite` support. Debian 13 does not package `lua-resty-hmac` or `bungle/lua-resty-random`.
   - EndGame's bundled `upstream/resty.tgz` is an opaque unverified tarball containing older/mixed snapshots (and `setup.sh` blindly extracts it over `/usr/local/share/lua/5.1/resty/`), so **`resty.tgz` is dropped completely**.
   - Instead, `poc/endgame/fetch.sh` clones the 4 tiny upstream pure-Lua repositories over Tor, verifies each immutable commit SHA, and copies only the 7 required `.lua` files into `poc/endgame/vendor-lua/resty/`. Task 11 copies `poc/endgame/vendor-lua/resty/` into `/etc/nginx/resty/resty/` (matching `lua_package_path "/etc/nginx/resty/?.lua;;";`).
   - All 22 OpenSSL FFI symbols used by these Lua modules (`EVP_aes_256_gcm`, `EVP_BytesToKey`, `EVP_CIPHER_CTX_*`, `HMAC_CTX_new`, `HMAC_Init_ex`, `HMAC_Update`, `HMAC_Final`, `SHA256_*`, `RAND_bytes`) were verified exported by Debian 13's `libcrypto.so.3`.

---

## Third-party components

### 1. Pinned pure-Lua `resty/*` libraries (`poc/endgame/vendor-lua/resty/`)

| File | Upstream repository | Pinned tag / commit SHA | SHA-256 | Notes |
|---|---|---|---|---|
| `resty/aes.lua` | `https://github.com/openresty/lua-resty-string` | `v0.16` (`7be2e1d907744f965af115819cca9e6580f2e760`) | `2c06e32631c5cca044cf7df94db99e05cc8c422f4bdd95dacf7801327c45a39e` | Matches EndGame's `dependencies/lua-resty-string` submodule SHA; adds optional `aad` vs `resty.tgz`'s v0.14 (100% compatible). |
| `resty/sha.lua` | `https://github.com/openresty/lua-resty-string` | `v0.16` (`7be2e1d907744f965af115819cca9e6580f2e760`) | `00877c4e9f813ca7f8326b1235158f456455f60c7368eeed973351c8217f48b6` | Required by `resty/sha256.lua`. |
| `resty/sha256.lua` | `https://github.com/openresty/lua-resty-string` | `v0.16` (`7be2e1d907744f965af115819cca9e6580f2e760`) | `b215c385915e919b84973d583cc055c5a9b2eae68977aa152a6dd2f8325fbc57` | Identical logic to `resty.tgz` (version string `0.14` -> `0.16`). |
| `resty/string.lua` | `https://github.com/openresty/lua-resty-string` | `v0.16` (`7be2e1d907744f965af115819cca9e6580f2e760`) | `dc0d4133b6917a7074742e9cedc9140e5409e766bb8f35d4617ab55d5e0215cd` | Identical logic to `resty.tgz` (version string `0.14` -> `0.16`). |
| `resty/cookie.lua` | `https://github.com/cloudflare/lua-resty-cookie` | `master` (`f418d77082eaef48331302e84330488fdc810ef4`) | `f947f5b11da2a2efc45edfb42793212af80fe9ae93f4f3b72233724dec5f46f1` | Matches EndGame's `dependencies/lua-resty-cookie` submodule SHA; supports `SameSite=Lax`. |
| `resty/hmac.lua` | `https://github.com/jkeys089/lua-resty-hmac` | `v0.06` (`a87e8e29e14e14896ff1f2fd7857997d72244a63`) | `4a1320d9ae09f1a3e4c92f710c514e1c4b45c824cd2e8719dfa4ee809ac28317` | Exact byte-for-byte match with `resty.tgz`'s `hmac.lua`. |
| `resty/random.lua` | `https://github.com/bungle/lua-resty-random` | `master` (`17b604f7f7dd217557ca548fc1a9a0d373386480`) | `6bd26b79dc416a01a882ce81b67f1c77038e6043c4bf04c72722be7c6516e67` | Exact byte-for-byte match with `resty.tgz`'s `random.lua`. |

### 2. Upstream installer scripts and repo metadata (read in place, never executed)

| Upstream file | What it installs / configures and from where |
|---|---|
| `setup.sh` | Targets Debian 12 (`bookworm`). Reads `endgame.config`, derives `MASTER_KEY` via OpenSSL PBKDF2-SHA256 (2M iterations), `sed`-patches `site.conf`, `lua/cap.lua`, `torrc`, `resty/*`. Adds external apt repos (`https://nginx.org/packages/debian`, `https://deb.torproject.org/torproject.org`, optionally `https://repo.i2pd.xyz/debian`, and Debian `unstable` for `linux-image-amd64` when `LATESTKERNEL=true`) using bundled keys in `repokeys/`. Installs `nginx`, build tools, `tor`, `nyx`, `socat`, `fail2ban`, `rkhunter`, `chkrootkit`, `debsecan`, `debsums`, `rng-tools`. Compiles `luajit2` + installs `lua-resty-*` from `dependencies/` into `/usr/local/`, overwrites `/usr/local/share/lua/5.1/resty` with `resty.tgz`, runs `nginx-update.sh`, writes systemd units (`endgame.service`, `nginx.service`), sets cron `*/5 * * * * root cd /etc/nginx/resty/ && ./captcha && nginx -s reload` (runs untrusted prebuilt binary as `root`!), optionally builds patched Tor (`tor-patch/tor-build.sh`), and reboots. **Never executed.** |
| `startup.sh` | Sets `ulimit -n 65536` and `ulimit -c unlimited` (contradicting `limits.conf`'s `core 0`!), launches `tor` (and commented-out `torrc2`/`torrc3` + `socat` backend proxies with `mode=777` sockets). **Never executed.** |
| `getdependencies.sh` | Clones 9 repos from GitHub (`nbs-system/naxsi`, `openresty/headers-more-nginx-module`, `openresty/echo-nginx-module`, `openresty/lua-nginx-module`, `openresty/luajit2` branch `v2.1-agentzh`, `vision5/ngx_devel_kit`, `openresty/lua-resty-string`, `cloudflare/lua-resty-cookie`, `bungle/lua-resty-session`) without pinning commits or hashes. **Never executed.** |
| `nginx-update.sh` | Downloads `https://nginx.org/download/nginx-$NGINXVERSION.tar.gz` over HTTPS without signature/hash verification and compiles 5 dynamic modules (`naxsi`, `headers-more`, `echo`, `ndk`, `lua`) from `dependencies/`. **Never executed.** |
| `dependencies/*` | 9 gitlink submodules (not initialized): `echo-nginx-module` (`6b11aa8f...`), `headers-more-nginx-module` (`06dc0be5...`), `lua-nginx-module` (`f44c1885...`), `lua-resty-cookie` (`f418d770...`), `lua-resty-session` (`38804b5f...`), `lua-resty-string` (`7be2e1d9...`), `luajit2` (`dc397b66...`), `naxsi` (`a59462b8...`), `ngx_devel_kit` (`91e30eb0...`). |
| `aptpreferences` | Pins Debian `bullseye` at 500, `unstable` at 100, and `linux-image-amd64` from `unstable` at 1000 (stale release pin from Debian 11 era). **Dropped.** |
| `repokeys/*` | Bundled GPG keys: `nginx.gpg` (comment in `setup.sh` notes it expired June 14 2024), `deb.torproject.org-keyring.gpg`, `i2pd.gpg`. **Dropped** (all packages come from Debian 13's trusted keyring). |

### 3. Rust `captcha-source` dependencies and RustSec audit

- **Locked & vendored:** 92 packages (`captcha 0.1.0` + 91 crates including `base64 0.21.7`, `image 0.24.9`, `imageproc 0.23.1`, `rand 0.8.8`, `rusttype 0.9.3`, `webp 0.2.6`, `libwebp-sys 0.9.6`) locked in `kept/sourcecode/captcha-source/Cargo.lock` and vendored over Tor into `poc/endgame/vendor/`.
- **`cargo-audit` availability:** Debian 13 (`trixie`) does not package `cargo-audit`. Instead, `https://github.com/rustsec/advisory-db` was shallow-cloned over Tor (`egress`) at commit `8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8`, and every package/version in `Cargo.lock` was checked against every TOML advisory under `crates/` using Python 3.13 stdlib `tomllib` + Cargo semver range matching:

```text
Advisory DB: https://github.com/rustsec/advisory-db @ 8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8
Total packages in Cargo.lock: 92
Vulnerability advisories (CVEs): 0
Informational advisories: 6
  RUSTSEC-2024-0443 | webp          | 0.2.6  | unsound      | patched: ['>= 0.3.1'] — webp crate may expose memory contents when encoding an image (GHSA-9q78-27f3-2jmh)
  RUSTSEC-2026-0097 | rand          | 0.7.3  | unsound      | patched: ['>= 0.10.1', '< 0.10.0, >= 0.9.3', '< 0.9.0, >= 0.8.6'] — Rand is unsound with a custom logger using rand::rng() (GHSA-cq8v-f236-94qc)
  RUSTSEC-2021-0140 | rusttype      | 0.9.3  | unmaintained | patched: [] — rusttype is Unmaintained
  RUSTSEC-2024-0436 | paste         | 1.0.15 | unmaintained | patched: [] — paste - no longer maintained
  RUSTSEC-2025-0058 | custom_derive | 0.1.7  | unmaintained | patched: [] — custom_derive crate is unmaintained
  RUSTSEC-2026-0192 | ttf-parser    | 0.15.2 | unmaintained | patched: [] — ttf-parser is unmaintained
```

- **Impact assessment:**
  - **0 vulnerability advisories** (`libwebp-sys 0.9.6` includes the libwebp 1.3.2+ CVE-2023-4863 fix).
  - **`RUSTSEC-2024-0443` (`webp 0.2.6`, unsound):** Triggered only if the slice passed to `Encoder::from_rgb` is shorter than `width * height * 3`. In `main.rs` lines 49 and 266–268, `img` is constructed as `ImageBuffer::<Rgb<u8>, _>::new(160, 160)` and passed verbatim with `(160, 160)`, so slice length is always exactly `76,800` bytes; zero untrusted input is processed. Acceptable for PoC.
  - **`RUSTSEC-2026-0097` (`rand 0.7.3`, unsound, transitive via `imageproc 0.23.1`; direct `rand` is `0.8.8`, patched):** Triggered only when a custom `log` logger calls `rand::thread_rng()` during reseeding with `log` feature enabled. `captcha` neither enables the `log` feature nor defines a custom logger. Not reachable.
  - **4 `unmaintained` notices (`rusttype`, `ttf-parser`, `paste`, `custom_derive`):** Compile-time macros or offline rendering of the two embedded TTF fonts only; zero network or untrusted input exposure.

---

## Removed files

The following files and directories from `poc/endgame/upstream/` were **excluded** from `poc/endgame/kept/` and must never be copied into any image:

- `sourcecode/gobalance/` — Go Onionbalance fork (replaced by Tor Project's Debian 13 `onionbalance` 0.2.4 package per owner's decision).
- `tor-patch/` (`minwork.patch`, `tor-build.sh`, `README.MD`) — custom Tor PoW minimum-work patch (we use stock Debian 13 `tor`).
- `i2pd.conf`, `tunnels.conf` — I2P daemon and tunnel configuration (Tor-only deployment).
- `torrc2`, `torrc3` — secondary Tor SOCKS daemons used for proxying to remote `.onion` backends (unused because fronts serve local static files).
- `resty/captcha` — **1,350,064-byte untrusted precompiled ELF x86_64 binary** shipped inside `upstream/resty/`; excluded and rebuilt from audited Rust source (`kept/sourcecode/captcha-source/`) with `cargo build --offline --frozen --release`.
- `resty.tgz` — opaque unverified tarball of mixed Lua modules; replaced by Debian 13 `lua-resty-core`/`lua-resty-lrucache` plus the 7 pinned upstream `.lua` files in `poc/endgame/vendor-lua/resty/`.
- `setup.sh`, `startup.sh`, `getdependencies.sh`, `nginx-update.sh`, `aptpreferences`, `repokeys/`, `dependencies/`, `jail.local`, `README.md`, `mentions.txt` — host installer scripts, stale apt pins/keys, uninitialized git submodules, and docs; replaced by explicit Dockerfiles.

---

## Signed-archive comparison (production gate)

pending — production gate

(When moving to production on the anonymous Qubes/Whonix workstation, download `/EndGameV3.tar.gz` over Tor from Dread, verify `/u/Paris`'s PGP signature and SHA-256 `1ba58a3eedf49ed5a87930255c6a0e755870eda1500ddf33d17769dab8d5827f` cited in `upstream/README.md`, and diff every kept file against this pinned GitHub commit `c052a294b0d6bd3169c7cafdb43a89da1582de9d` before building production fronts.)
