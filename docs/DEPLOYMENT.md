# Production Deployment & Operations Guide (As-Code, Stateless)

This guide walks through a complete production deployment — from pre-launch verification to a running 5-VPS onion blog and effortless Day-2 operations — using `ops/blogctl`, stateless `cloud-init` images, and a single declarative `fleet.json`.

> **Design §7.1 Rule:** Execute every step below on your **anonymous workstation** (Qubes OS + Whonix, or multi-device Tails over Tor bridges). Never copy PoC keys, themes, posts, or build artifacts from a non-anonymous machine.

---

## Phase 0: Pre-Launch Gates (One-Time)

1. **Clearnet exposure hygiene:** If prior design research ran on your home connection, leave a deliberate time gap or operate your anonymous workstation over a different connection (always through private Tor `obfs4`/`webtunnel` bridges).
2. **Verify Dread's signed EndGame archive (Production Gate #2):**
   Download `/EndGameV3.tar.gz` and its signature over Tor on your anonymous workstation, verify `/u/Paris`'s key fingerprint across independent mirrors, and run the automated gate verifier:

   ```bash
   ops/blogctl verify-endgame \
     --archive ~/downloads/EndGameV3.tar.gz \
     --sig ~/downloads/EndGameV3.tar.gz.asc \
     --keyring ~/downloads/paris.gpg
   ```

   This automatically checks SHA-256 `1ba58a3eedf49ed5a87930255c6a0e755870eda1500ddf33d17769dab8d5827f`, verifies the `gpgv` signature, and diffs every kept file against our audited commit `c052a294b0d6bd3169c7cafdb43a89da1582de9d`. Inspect any reported diff before proceeding.
3. **Compile the Rust captcha binary offline on `blog-build`:**
   Build `captcha-source` natively on Debian 13 using vendored crates (`cargo build --offline --frozen --release`) and copy only the stripped `endgame-captcha` binary.

---

## Phase 1: Set Up the Anonymous Workstation (One-Time)

### Option A: Qubes OS + Whonix (Recommended)

Create 4 AppVMs (`blog-build`, `blog-sign`, `blog-vault` with `NetVM: none`; `blog-admin` with `NetVM: sys-whonix` configured with private Tor bridges), then generate and install the entire qrexec policy + RPC suite in one command:

```bash
ops/blogctl qubes-setup --out ./qubes-kit
```

Apply each generated installer in its compartment:
- **`dom0`:** `sudo bash qubes-kit/dom0/install-dom0.sh` (installs `/etc/qubes/policy.d/30-onion-blog.policy` where **every vault operation requires interactive `ask`** and `@anyvm` is `deny`).
- **`blog-vault`:** `bash qubes-kit/blog-vault/install.sh` (installs `/etc/qubes-rpc/onionblog.Vault*`; `VaultSignStatement` derives addresses strictly from vault key state via `--derive`).
- **`blog-sign`:** `bash qubes-kit/blog-sign/install.sh` (installs `/etc/qubes-rpc/onionblog.Sign*`; `SignBundle` is gated by `ask` in `dom0`, pulls the unsigned tar **directly from `blog-build`** via `BuildFetchTar` so `blog-admin` never feeds untrusted content, and requires interactive manifest-diff confirmation inside `blog-sign`).
- **`blog-build`:** `bash qubes-kit/blog-build/install.sh` (installs `/etc/qubes-rpc/onionblog.Build*`; `BuildWriteFile` allows ONLY `+address_txt_asc` with `ask`).
- **Dedicated `sys-whonix-blog` gateway:** clone `sys-whonix` into a dedicated gateway for `blog-admin` (so per-VPS `*.auth_private` files are not shared with other workstations). Edit `qubes-kit/sys-whonix/40-onionblog-blog-admin.yml` to substitute `blog-admin`'s Qubes IP (`qvm-prefs blog-admin ip`), install it to `/usr/local/etc/onion-grater-add.d/`, and restart `onion-grater` (allows ONLY `GETINFO version`, `HSFETCH`, and `HS_DESC*` events — denies `SETCONF`/`ADD_ONION`/`SIGNAL`). Place per-machine `*.auth_private` files into `sys-whonix-blog`'s `ClientOnionAuthDir` (`/var/lib/tor/onion-auth/`) and reload Tor.
- **`blog-admin`:** `install -D -m 600 qubes-kit/blog-admin/config.json ~/.onionblog/config.json` (set `"tor_control_host": "10.152.152.10"` and `"tor_control_port": 9051` when routing through `sys-whonix-blog`). Optionally enable both `onionblog-watch.service` and daily `onionblog-rekey.timer` (`blogctl rekey-fronts`).

### Option B: Multi-Device Tails Fallback

Use the generated `qubes-kit/tails/config.json` in your online Tails `admin` persistent volume, pointing `transfer_dir` at a dedicated wiped transfer USB. Keep `vault` and `build`/`sign` strictly on an air-gapped device. During Phase 2 (initial key ceremony), run `bash qubes-kit/tails/pin-keys.sh /media/amnesia/ONIONBLOG-TRANSFER` to pin `identity.gpg` and `content.gpg` into `~/.onionblog/keys/` (verified by fingerprint — `blogctl verify` and `move-address` refuse unpinned USB keyrings). Never place plaintext `.key` files on flash: encrypt key exports offline with `gpg --symmetric --cipher-algo AES256 -o <master|backup>.key.gpg` (enforced by `blogctl`), and wipe the transfer directory immediately after every transfer.

---

## Phase 2: Offline Key Ceremony (One-Time)

Run once inside the air-gapped compartments:

1. **In `blog-vault`:**
   ```bash
   python3 /opt/op/vault.py init --uid "Your Blog Identity"
   # Creates: offline Identity PGP key, live master.key, offline backup.key
   # Save the printed identity fingerprint for external announcement.
   ```
2. **In `blog-sign`:**
   ```bash
   python3 /opt/op/sign.py init --uid "Your Blog Content Signing"
   ```
3. **Certify content key & populate initial public keys in `blog-build/site/static/`:**
   - Certify `blog-sign`'s public key with `blog-vault`'s Identity key (`vault.py certify-content`), import the cert back into `blog-sign` (`sign.py import-cert`).
   - Place `identity.asc`, certified `content.asc`, and the initial clear-signed `address.txt.asc` (`vault.py sign-statement --derive`) into `blog-build/site/static/`.
   - Create your fresh, original Hugo templates, captcha styling/fonts, and first post in `blog-build/site/`.

---

## Phase 3: Generate Stateless VPS Images (As-Code)

Generate standalone Debian 13 bootstrap kits (recommended — cloud-init user-data limits on many VPS providers are 16–64 KB, whereas a front kit with `endgame-captcha` is larger):

```bash
ops/blogctl bootstrap-bundle \
  --role both \
  --out ./vps-kits \
  --captcha-bin /path/to/endgame-captcha
```

Run `sudo bash install.sh` **via the VPS provider's web console** (recommended — keeps public SSH closed from boot). Only pass `--allow-bootstrap-ssh` if a provider lacks a web console, and always pin the bootstrap host key with `enroll --bootstrap-ssh ... --bootstrap-host-key "..."` before running lockdown. *(For providers that support large user-data, `ops/blogctl cloud-init --role both --out ./vps-init` is also available.)*

What each stateless image automatically configures on first boot:
- UTC timezone, swap disabled & masked, volatile `journald` (64 MB RAM), `rsyslog` disabled, core dumps disabled (`limits.conf` + `fs.suid_dumpable=0` + `kernel.core_pattern=|/bin/false`), `/etc/fstab` `tmpfs` mounts (`/run/onion` 256 MB / `/run/ob` 128 MB).
- BBR congestion control + kernel hardening (`99-onion-hardening.conf` sysctl) + strict **inbound AND outbound** `nftables` (`output policy drop`; clearnet allowed only for `debian-tor` and NTP/NTS strictly for `_chrony`; zero outbound DNS port 53 after lockdown — NTS hostnames are pinned in `/etc/hosts` during bootstrap) + systemd `IPAddressDeny=any` on all non-Tor services.
- Installs `tor` + `apt-transport-tor` + `chrony` (NTS) first, switches APT to Debian's `.onion` mirrors via loopback SOCKS `127.0.0.1:9055` (restricted to `_apt`), and pulls role packages (`nginx`, `onionbalance`, etc.) over Tor.
- Production `torrc` (no testnet directives; persistent guard `DataDirectory` on fronts with ephemeral tmpfs `instance` & `health-onion`; `CookieAuthFileGroupReadable 0` on both Tor processes + scoped `tor-close-proxy` Unix socket for `CLOSECIRCUIT` only), `vanguards` (`num_layer3_guards = 8`, `bandguards` enabled with narrow Tor 0.4.9 `HSSR_JOINED` patch) on **both fronts and balancer**, `POW_QUEUE=0`, `SLOT_SECONDS = 86400`, canonical-base64 EndGame `cap.lua` with OpenSSL `random.bytes(32)` CSPRNG, `PermitRootLogin no` + forced-command `ops` SSH user + isolated onion `HostKey /var/lib/poc/ssh/ssh_host_ed25519_key`, `DisableForwarding yes` + `internal-sftp -P symlink,hardlink`, and persistent `/var/lib/poc/dropped.json`.
- Generates unique per-VPS admin onion, ephemeral health onion (fronts), and isolated onion SSH host key, printing `/root/enrollment.json`.

---

## Phase 4: Rent 5 VPSes & Converge Declaratively (`fleet.json`)

1. **Procure 5 Debian 13 VPSes** (~$80–150/mo total):
   - 4 fronts (`front1`–`front4`): 2 vCPU / 4 GB RAM on 4 distinct providers in 4 countries.
   - 1 balancer (`balancer`): 1–2 vCPU / 2 GB RAM on a 5th provider prioritized for uptime stability.
   - Pay exclusively in Monero (XMR) over Tor using a unique circuit, unique alias, and disposable email per provider.
   - Paste `onionblog-front-cloud-init.yaml` into each front's user-data and `onionblog-balancer-cloud-init.yaml` into the balancer's user-data.
2. **Record the 5 public `/root/enrollment.json` outputs in `fleet.json`** (starting from [ops/fleet.example.json](../ops/fleet.example.json)). Notice `fleet.json` contains **zero secrets** — only `.onion` addresses, public SSH host keys, and defense toggles.
3. **Preview and apply the fleet declaratively from `blog-admin`:**

   ```bash
   # Preview changes
   ops/blogctl --mode prod diff --spec fleet.json

   # Generate fresh per-machine SSH + X25519 client-auth keys, pin known_hosts,
   # and emit public-only lockdown scripts into ./lockdown/
   ops/blogctl --mode prod apply --spec fleet.json --out ./lockdown
   ```

4. **Lock down each VPS** (via provider console or temporary bootstrap SSH over Tor):
   Run the corresponding `./lockdown/apply-public-<name>.sh` on each server. It:
   - Installs **only public materials** (`admin.pub`, `inbox.pub`, `operator.auth`, `balancer.auth`, `content.gpg`, `master_address`).
   - Permanently disables public `ssh`/`sshd`.
   - Activates strict zero-inbound `nftables.conf` (`policy drop`; loopback + established only).
   - Starts all systemd services and asserts `ss -Hltn` / `ss -Hlun` have **zero non-loopback listeners**.

5. **Load live `master.key` into balancer tmpfs & converge balancer registration:**

   ```bash
   # Prompts dom0 'ask' to pipe master.key from blog-vault -> balancer:/run/ob/master.key (tmpfs)
   ops/blogctl --mode prod reboot-balancer

   # Converge balancer fronts.json + config.yaml + reload Onionbalance
   ops/blogctl --mode prod apply --spec fleet.json

   # Publish initial bundle v1 and verify everything end-to-end
   ops/blogctl --mode prod publish --version 1
   ops/blogctl --mode prod status
   ops/blogctl --mode prod verify
   ```

---

## Phase 5: Ongoing Maintenance (~15 min/week)

### Publishing a Post

```bash
# 1. Scaffold a clean UTC post in blog-build, then edit its Markdown
ops/blogctl --mode prod new-post --title "Post Title" --slug post-title

# 2. Build (with leakcheck) -> sign -> atomic SFTP upload (auto-increments version!)
ops/blogctl --mode prod publish
# Bundle stages immediately and activates simultaneously across all 4 fronts at 00:00 UTC.
```

### Weekly Health & Integrity Check

```bash
ops/blogctl --mode prod status   # Fleet health, self-checks, dropped list, master descriptor intro points
ops/blogctl --mode prod verify   # Cross-front SHA-256 match + gpgv check of address.txt.asc & every source.md.asc
```

### Keeping Fronts Up to Date (Stateless Preferred)

You have two simple options:
- **Option A — Stateless Immutable Refresh (Preferred):** Boot a fresh Debian 13 VPS with `onionblog-front-cloud-init.yaml`, swap that front's public fields in `fleet.json`, run `ops/blogctl --mode prod apply --spec fleet.json --out ./lockdown`, apply `apply-public-<front>.sh`, run `apply` again, and destroy the old VPS. Zero drift.
- **Option B — Rolling In-Place Security Upgrade:**
  ```bash
  ops/blogctl --mode prod upgrade
  ```
  Upgrades fronts **strictly one at a time** over Debian `.onion` mirrors (refusing if `< 3/4` fronts are healthy), always re-keys and re-registers each upgraded front on the balancer, and waits for `selfcheck=ok` before touching the next front.

### Daily Staggered Front Re-Keying (M-5)

Enable `qubes-kit/blog-admin/onionblog-rekey.timer` (or run `ops/blogctl --mode prod rekey-fronts`) so every front rotates its ephemeral tmpfs instance key once per day one at a time, bounding the maximum window of an undetected live-RAM-seized clone to `<= 24 h`.

### Continuous Balancer Watchdog

Install the generated user service in `blog-admin` (`qubes-kit/blog-admin/onionblog-watch.service`) or run:

```bash
ops/blogctl --mode prod watch --auto-calibrate --notify-cmd 'notify-send "ONIONBLOG BALANCER LOSS"'
```

On unplanned loss, it alerts loudly by default (exit 3) without auto-latching so a local bridge outage cannot cause a false latch. Pass `--auto-latch` explicitly if you want it to automatically write `state/balancer_status = compromised` (permanently blocking `master.key` re-provisioning).

### Incident Runbooks (One Command Each)

| Incident | Command | What Happens |
|---|---|---|
| **Planned balancer maintenance / reboot** | `ops/blogctl --mode prod reboot-balancer` | Opens 600 s window → reboots balancer → prompts `dom0` to pipe `master.key` into tmpfs via write-only `push-master-key` → restarts Onionbalance → clears window immediately. Refuses if `compromised`. |
| **Seized / dropped front** | Swap front entry in `fleet.json` → `ops/blogctl --mode prod apply --spec fleet.json --out ./lockdown` | Generates brand-new SSH, X25519 client-auth, and balancer health-auth keys; prunes old keys; emits lockdown script; re-registers fleet while preserving any other dropped fronts in `dropped.json`. |
| **Quick front rekey only** | `ops/blogctl --mode prod replace-front front2 --rekey-only` | Reboots `front2` (new tmpfs instance & health keys + EndGame secrets), waits for new onions, rotates health auth, updates balancer & clears `front2` from `dropped.json` only after its instance address changes. |
| **Unplanned balancer loss / seizure** | Immediately `ops/blogctl --mode prod latch` → boot fresh replacement balancer with a never-used name (e.g. `balancer-b`, `balancer-c`) → `ops/blogctl --mode prod enroll --name <new-balancer> --role balancer --enrollment enrollment.json --out ./lockdown` → run `apply-public-<new-balancer>.sh` on VPS → `ops/blogctl --mode prod move-address --confirmed --target <new-balancer>` → `ops/blogctl --mode prod export-spec --out fleet.json` | Immediately halts all balancer ops (`compromised` latch), loads offline `backup.key` onto `<new-balancer>`, rotates health client-auth (revoking old balancer), updates reachable fronts' `master_address`, rekeys fronts, atomically promotes backup & mints fresh offline `backup.key`, clear-signs vault-derived `address.txt.asc`, publishes `bundle-(N+1)`, permanently burns & prunes the old balancer, and refreshes `fleet.json`. Destroy old balancer VPS. |
| **Monthly rotating drills** | `ops/blogctl --mode prod drill --month 1\|2\|3\|4` | Rotates: Month 1 front rekey, Month 2 planned balancer reboot, Month 3 clean-room signature check (`address.txt.asc` + `MANIFEST.txt.asc` + posts), Month 4 non-destructive leakcheck regression test. |
