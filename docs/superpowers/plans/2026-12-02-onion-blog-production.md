# Anonymous Onion Blog: Production Deployment Plan

Date: 2026-12-02
Status: ready for owner review (deliberately **not committed** — no git commits or `git add`)
Design spec: `docs/superpowers/specs/2026-11-27-onion-blog-design.md` (approved 2026-11-27)
PoC baseline & audit: `poc/results/SUMMARY.md`, `poc/audit/endgame.md`

---

## 0. Hard Pre-Launch Gates (Must Clear Before Spending or Deploying)

1. **Clearnet exposure window (Design §7.1):**
   On 2026-11-27, initial research from the PoC machine contacted GitHub (`akshzyx/EndGame`, `torproject/onionbalance`), `packages.debian.org`, `monero.observer`, and `mallory.ai` over clearnet. Before launching production:
   - Leave a deliberate time gap before provisioning production servers, **or** operate the production workstation from a different network connection (always over Tor bridges).
   - **Never copy any file, key, theme, binary, or post from the PoC machine to the production workstation.** Re-fetch the pinned upstream sources fresh over Tor on the anonymous workstation and write all real blog content, HTML templates, and captcha visuals/fonts fresh there.
2. **EndGame signed-archive comparison gate (`poc/audit/endgame.md`):**
   - On the anonymous workstation over Tor, obtain `/EndGameV3.tar.gz` and verify `/u/Paris`'s OpenPGP signature (and SHA-256 `1ba58a3eedf49ed5a87930255c6a0e755870eda1500ddf33d17769dab8d5827f`). Note Dread's October 2026 address takeover: verify the PGP key fingerprint through multiple independent archival/community mirrors before trusting the signature.
   - Diff every kept file (`nginx.conf`, `site.conf`, `lua/cap.lua`, `resty/caphtml.lua`, `resty/queue.html`, `resty/cap_d.css`, `sourcecode/captcha-source/*`) against the PoC's audited commit `c052a294b0d6bd3169c7cafdb43a89da1582de9d`. Inspect any delta line by line before building.
   - Continue to **exclude** `sourcecode/gobalance`, `tor-patch`, `i2pd.conf`, `tunnels.conf`, `torrc2`, `torrc3`, `resty.tgz`, and the precompiled `resty/captcha` ELF binary.
3. **Optional local load-test sign-off:**
   - The PoC verified 7/7 non-flood scenarios (`s1_baseline`, `s4_seizure`, `s5_stolen_key`, `s6_balancer_loss`, `s7_address_move`, `s8_content`, `s9_leaks`). If you want measured Tor-layer defense selection (`s3_defenses.json`) before renting servers, supply your own local `poc/flood/` load driver matching `docs/superpowers/plans/2026-11-27-onion-blog-poc.md:681-683` and run `python3 poc/scenarios/run_all.py` on the offline `poc_tornet`.

---

## 1. Anonymous Operator Workstation

### 1.1 Primary: Qubes OS + Whonix (4 Compartments)

Mirror the verified PoC container boundaries using four isolated AppVMs (with `whonix-gw` configured to use private `obfs4` or `webtunnel` bridges so your ISP never sees Tor use):

| Qube | NetVM | Keys Held | Software & Role |
|---|---|---|---|
| `blog-build` | **None** | **None** | `hugo`, `mat2`, `libimage-exiftool-perl`, `publish.py` (`leakcheck`). Writes Markdown, builds static site in UTC, strips image metadata, refuses any secret/leak finding. |
| `blog-sign` | **None** | Content-signing OpenPGP key (`GNUPGHOME` local, split-GPG backend) | `gpg`, `sign.py`. Signs every post (`source.md.asc`) and creates/signs deterministic `bundle-N.tar` + `.sig`. |
| `blog-admin` | `sys-whonix` (bridges) | Per-machine SSH admin/inbox keys, per-machine Tor `.auth_private` keys, pinned `known_hosts` | `openssh-client`, `tor`, host runbooks (`register_fronts.py`, `reprovision_master.py`, `publish.py`, `watch_balancer.py`, `move_address.py`). |
| `blog-vault` | **None** (vault VM) | Offline **Identity OpenPGP key**, live **Master onion key**, offline **Backup master onion key** | `gpg`, `onionbalance-config`, `vault.py`. Certifies content key, clear-signs `address.txt.asc`, exports `master`/`backup` key **only** via explicit qrexec policy to `blog-admin`. |

**qrexec policies (`/etc/qubes/policy.d/30-onion-blog.policy` in `dom0`):**
- `blog-build -> blog-sign`: allow one-way tar pipe of built `public/` directory only.
- `blog-sign -> blog-admin`: allow one-way pipe of `bundle-N.tar` + `.sig` only.
- `blog-vault -> blog-admin`: **`ask`** (never `allow`!) for exporting `master.key` or `backup.key`, so every key export requires explicit operator confirmation in `dom0`.
- `blog-vault -> blog-build`: `ask` for exporting public `identity.asc`, certified `content.asc`, and signed `address.txt.asc`.

### 1.2 Fallback: Multi-Device Tails Variant (If Qubes Hardware Is Unavailable)

If you cannot run Qubes OS, enforce the §3 anti-goal across **two physically separate Tails USBs + one air-gapped machine**:
1. **Air-gapped offline device (Wi-Fi/Bluetooth physically removed/disabled):**
   - USB A (`vault`): LUKS persistent storage holding the Identity key, live Master key copy, and Backup master key. Booted only for initial keygen, certifying the content key, planned balancer reboots, or address moves.
   - USB B (`build + sign` separated via two encrypted volumes or two USBs): Hugo, `mat2`, `publish.py`, and content-signing key.
2. **Online Tails device (Tor over bridges):**
   - USB C (`admin`): SSH keys, `.auth_private` keys, pinned `known_hosts`, and upload/admin scripts.
   - Transfer signed bundles and (only during planned reboots/moves) master keys via a dedicated wiped transfer USB (securely overwritten / wiped immediately after transfer). Never plug USB A into an online machine.

---

## 2. Hosting Fleet Procurement (Budget: $80–150/mo in Monero)

Rent **5 Debian 13 (`trixie`) VPSes** on **5 independent providers in 5 distinct jurisdictions**:
- **4 Front VPSes (`front1`–`front4`):** 2 vCPU, 4 GB RAM, 20–40 GB SSD each (~$15–25/mo each). Optimize for provider diversity and network capacity; fronts are disposable.
- **1 Balancer VPS (`balancer`):** 1–2 vCPU, 2 GB RAM (~$10–20/mo). **Prioritize uptime and stability above price**, because any unplanned outage counts as key theft and triggers an address move (owner decision §6.5).
- **Procurement hygiene (§6.7):**
  - Pay exclusively in Monero (XMR) from a wallet funded without KYC linkage.
  - Create every provider account over Tor (new circuit per provider) using a unique made-up name, disposable email, and unique password.
  - Never reuse SSH keys, hostnames, or provider credentials across machines.

---

## 3. Base OS Hardening (All 5 Debian 13 Servers)

Apply on first console login (over Tor through the provider's web console or temporary bootstrap SSH, then disable public SSH permanently):

1. **No disk persistence for secrets or logs:**
   - Disable swap permanently: `swapoff -a`, remove swap entries from `/etc/fstab`, mask systemd swap units.
   - Disable core dumps: install audited `limits.conf` (`* soft core 0`, `* hard core 0`, `root soft nofile 8192`, `root hard nofile 8388608` — also add `debian-tor` and `www-data` `nofile` limits).
   - Configure `systemd-journald` to RAM only: `/etc/systemd/journald.conf.d/volatile.conf` with `Storage=volatile`, `RuntimeMaxUse=64M`, and remove `/var/log/journal`.
   - Disable `rsyslog` / persistent auth logs or redirect to tmpfs.
   - Mount dedicated `tmpfs` filesystems in `/etc/fstab` with `noexec,nosuid,nodev` (except where needed):
     - Fronts: `tmpfs /run/onion tmpfs size=256M,mode=0755,uid=0,gid=0,nosuid,nodev 0 0` (with `debian-tor`-owned `0700` `tor-auth/` subdir for control cookies)
     - Balancer: `tmpfs /run/ob tmpfs size=128M,mode=0755,uid=0,gid=0,nosuid,nodev 0 0` (with `debian-tor`-owned `0700` `tor-auth/` subdir for control cookie)
2. **Kernel & TCP hardening (`sysctl`):**
   - Apply `/etc/sysctl.d/99-onion-hardening.conf` based on the audited `poc/endgame/kept/sysctl.conf`:
     - Network/TCP: `net.core.somaxconn=65536`, `net.core.netdev_max_backlog=524288`, `net.ipv4.tcp_syncookies=1`, `net.ipv4.tcp_rfc1337=1`, `net.ipv4.tcp_fin_timeout=20`, `net.ipv4.tcp_keepalive_time=240`, `net.ipv4.tcp_slow_start_after_idle=0`, `net.ipv4.tcp_tw_reuse=1`, `net.core.default_qdisc=fq`, `net.ipv4.tcp_congestion_control=bbr`, `fs.file-max=8388608`.
     - Kernel/IP hardening: `kernel.kptr_restrict=2`, `kernel.sysrq=0`, `kernel.yama.ptrace_scope=1`, `kernel.unprivileged_bpf_disabled=1`, `net.core.bpf_jit_harden=2`, `fs.protected_fifos=2`, `dev.tty.ldisc_autoload=0`, `net.ipv4.conf.all.accept_redirects=0`, `net.ipv4.conf.all.send_redirects=0`, `net.ipv4.conf.all.rp_filter=1`, `net.ipv6.conf.all.accept_redirects=0`.
     - **Do NOT enable `kernel.modules_disabled=1`** until verifying all required kernel modules (`tcp_bbr`, `nftables`, `sch_fq`) are loaded at boot.
3. **Firewall (`nftables`) — zero inbound ports on public IP:**
   - Default `input` policy `drop`; allow `lo` (`iifname "lo" accept`) and `ct state established,related accept` only.
   - Verify with `ss -Hltn` and `ss -Hlun` that **no socket listens on any non-loopback address** (`0.0.0.0`, `::`, or public IP).
4. **NTP / Time sync:**
   - Keep `systemd-timesyncd` or `chrony` synced to UTC (`timedatectl set-timezone UTC`) so Tor consensus validation and 00:00 UTC activation slots stay accurate.

---

## 4. Production Configuration Deltas from the Tested PoC

Re-apply the tested PoC architecture (`poc/front/`, `poc/balancer/`, `poc/lib/pocblog/`) using pinned Debian 13 packages (`tor 0.4.9.15+`, `onionbalance 0.2.4`, `nginx`, `libnginx-mod-http-lua`, `libnginx-mod-http-ndk`, `libnginx-mod-http-headers-more-filter`, `lua-resty-core`, `lua-resty-lrucache`, `openssh-server`, `python3-stem`, `python3-cryptography`, `gpgv`) and pinned upstream `vanguards 0.4.0-dev1` (`6aea6ce32b06098a597f4203ec3fbb06a0859bab`) + audited EndGame (`c052a294b0d6bd3169c7cafdb43a89da1582de9d`, verified against the Dread signed archive).

Apply these exact **PoC -> Production** changes:

| Component | PoC Setting | Production Setting |
|---|---|---|
| Tor network config | `%include /etc/poc/tornet/client.conf` (`TestingTorNetwork 1`) | **Remove** `TestingTorNetwork 1` and `DirAuthority` lines (use public Tor network). |
| Onionbalance CLI | `onionbalance ... --is-testnet` | **Remove `--is-testnet`**: `/usr/sbin/onionbalance -i 127.0.0.1 -p 9051 -c /run/ob/config.yaml -v info` |
| Vanguards (`vanguards.conf`) | `num_layer2_guards = 4`, `num_layer3_guards = 4` (sized for 15-relay `tornet`) | Restore upstream defaults: `num_layer2_guards = 4`, `num_layer3_guards = 8` (public Tor has thousands of Fast+Stable relays). |
| Activation slot (`SLOT_SECONDS`) | `300` s (5 min) | **`86400` s** (daily at `00:00 UTC`). |
| Balancer admin timeout (`ADMIN_TIMEOUT_S`) | `180` s (3 min) | **`1800` s** (30 min). |
| Balancer republish timeout | `90` s (`3 x 30s` testnet interval) | Measure live public-Tor Onionbalance republish interval during soak test (typically ~10–15 min) and set `--republish-timeout` to `3 x observed` (e.g., `2700` s). |
| `cap.lua` line 81 entropy (Audit finding) | `resty.random.token(32)` (Lua `math.random`, 32-bit seed) | Patch to `resty.random.bytes(32)` (OpenSSL `RAND_bytes`, full 256-bit CSPRNG) before hashing `cookie_token`. |
| EndGame branding & captcha fonts | Stock PoC placeholders & `font.ttf`/`plain.ttf` | Fresh custom styling, copy, and newly sourced open-source fonts generated on `blog-build` (zero JS, zero external URLs). |
| Hugo site & theme | Bare PoC HTML & placeholder posts | Fresh minimal static templates and real Markdown posts created only on `blog-build` (`timeZone = "UTC"`, `disableHugoGeneratorInject = true`, `enableGitInfo = false`). |
| Front Tor-layer flags | `INTRO_DOS=1`, `POW_QUEUE=1`, `VANGUARDS=1` | Keep `INTRO_DOS=1` and `VANGUARDS=1` by default; adjust `POW_QUEUE` if local flood testing (`s3_defenses.json`) shows no measurable gain. Keep `minwork.patch` and `HiddenServicePoWEffort` **OFF** (incompatible with Onionbalance). |
| Front `torrc` warnings | Keep `HiddenServiceMaxStreams 10`, `HiddenServiceMaxStreamsCloseCircuit 1` | Never copy upstream EndGame's `ControlPort ... WorldWritable` or `NumEntryGuards 4 / NumPrimaryGuards 18`. |
| Captcha build | Offline `cargo build --offline --frozen --release` in Docker | Build natively on `blog-build` (or offline Debian 13 build VM) using vendored crates + verified `Cargo.lock`, deploy only the stripped binary. |

---

## 5. Step-by-Step Production Bring-Up

1. **Generate offline keys in `blog-vault`:**
   - Create Identity OpenPGP key (ed25519, strong passphrase, offline only). Record its fingerprint for publication on the blog and external announcement channels.
   - Generate live `master.key` and offline `backup.key` via `onionbalance-config` (`vault.py init`). Keep `backup.key` strictly offline in `blog-vault`.
2. **Generate content key in `blog-sign` and certify in `blog-vault`:**
   - Generate ed25519 content-signing key in `blog-sign`, export public key via qrexec to `blog-vault`, certify with the Identity key (`vault.py certify-content`), export certified `content.asc` + `identity.asc` + initial clear-signed `address.txt.asc` to `blog-build/site/static/`.
3. **Bootstrap each VPS over provider console:**
   - Apply Section 3 hardening and install packages over Tor (or standard Debian HTTPS repos via Debian security mirrors).
   - Generate per-machine SSH keypairs (`admin` + `inbox`) and Tor v3 X25519 client-auth keypairs in `blog-admin`.
   - Copy **only public files** (`ssh/admin.pub`, `ssh/inbox.pub`, `authorized_clients/operator.auth`, `authorized_clients/balancer.auth`, `content.gpg`, `master_address`) onto each front, and `ssh/admin.pub`, `authorized_clients/operator.auth`, `health-client-auth/*.auth_private` onto `balancer`.
   - Read each machine's `admin-onion/hostname`, `health-onion/hostname`, and SSH host public key (`/etc/ssh/ssh_host_ed25519_key.pub`) over the console, pin every host key in `blog-admin`'s `known_hosts` (`StrictHostKeyChecking yes`), and **disable public SSH / verify firewall drops all inbound traffic**.
4. **Provision live master key & register fronts (from `blog-admin`):**
   - Pipe `master.key` from `blog-vault` -> `blog-admin` -> `balancer:/run/ob/master.key` (tmpfs, mode `0600`) inside the initial planned window and start `onionbalance`.
   - Run `register_fronts.py` to collect all 4 fronts' `/run/onion/instance/hostname` over SSH, write `fronts.json` + `config.yaml` on `balancer`, and restart `onionbalance`.
   - Verify via a clean Tor Browser / Whonix client that:
     - Master descriptor contains intro points from all 4 fronts (expected: 8 intro points, 2 per front).
     - Loading `/` presents EndGame's queue -> no-JS Rust captcha -> static blog content.
     - `/keys/identity.asc`, `/keys/content.asc`, `/address.txt.asc`, and `<post>/source.md.asc` verify cleanly with `gpgv`.
5. **Publish initial content bundle (v1):**
   - Run `publish.py --version 1` (`blog-build` -> `blog-sign` -> `blog-admin` SFTP `.part` + atomic rename to all 4 fronts).
   - Verify activation occurs at the `00:00 UTC` slot boundary on all 4 fronts.

---

## 6. Ongoing Operations & Incident Runbooks (~2 h / Week)

### 6.1 Publishing Posts
- Write posts in `blog-build`; upload signed bundles from `blog-admin` at times unrelated to writing or your local waking hours.
- Bundles stage immediately and activate simultaneously on all 4 fronts at `00:00 UTC`. Never manually bypass slot activation.

### 6.2 Planned Balancer Maintenance / Reboot
- **Residual risk note:** `StrictHostKeyChecking yes` + the **600 s planned-reboot window** prevents an impersonator who seized the balancer disk from obtaining `master.key` outside a planned reboot, leaving only the narrow residual risk of a disk seizure occurring *inside* an active 600 s reboot window.
- Procedure: run `reprovision_master.py --key master --target balancer --begin-planned-reboot` right before rebooting `balancer`, confirm qrexec export in `dom0`, verify `onionbalance` resumes publishing, and confirm the window clears immediately on completion.

### 6.3 Unplanned Balancer Loss -> Address Move (Mandatory per Owner Decision §6.5)
- `watch_balancer.py` monitors `balancer` SSH (`--admin-timeout 1800`) and master descriptor republishing (`--republish-timeout <3x observed>`).
- **Any unplanned loss, crash, or unexplained reboot marks `balancer` as `compromised` permanently** — even if the VPS comes back online. Do **not** re-send `master.key`.
- Procedure:
  1. Rent a fresh 5th VPS (`balancer-b`) on a new Monero-paid provider, harden per Section 3, pin its SSH host key.
  2. Run `move_address.py --confirmed`: loads offline `backup.key` from `blog-vault` onto `balancer-b`, updates every front's `master_address`, re-keys all 4 fronts (`--rekey all`), generates a fresh offline `backup.key` in `blog-vault`, clear-signs the new `address.txt.asc` (`supersedes: <old_master>`), and publishes `bundle-(N+1)`.
  3. Destroy the old `balancer` VPS at the provider.

### 6.4 Seized or Cloned Front Replacement
- If `guard.py` drops a front (`DROP_SELF_REPORTED_MISMATCH` or `DROP_UNREPORTED_INTRO_POINTS`), or a provider suspends/seizes a front:
  1. Treat that front's instance key, cookie `KEY`/`SALT`, and admin/health onion keys as burned.
  2. Cancel the VPS, rent a replacement on a new provider, harden per Section 3 with fresh SSH & client-auth keys, register it via `register_fronts.py`, and confirm it contributes intro points to the master descriptor.

### 6.5 Weekly Maintenance & Monthly Rotating Drills
- **Weekly (~2 h):**
  - Apply Debian 13 security updates (`apt-get upgrade`) across fronts one at a time (re-registering each after any reboot so capacity stays >= 3/4).
  - Review `guard.log` and `selfcheck.log` on tmpfs; verify all 4 fronts report `selfcheck == "ok"` and identical `bundle_version`.
  - Run an integrity probe fetching pages and `source.md.asc` directly through each front's instance address and verifying against the signed bundle.
- **Monthly (rotate 1 drill/month):**
  - Month 1: Unannounced front reboot + re-key + `register_fronts.py`.
  - Month 2: Planned `balancer` reboot + 600 s window re-provision.
  - Month 3: Full clean-room verification of `identity.asc`, `content.asc`, `address.txt.asc`, and post signatures from an unprivileged Tor Browser / Tails session.
  - Month 4: Leak-check regression test on `blog-build` (verify planted fake key refuses with exit 2).
