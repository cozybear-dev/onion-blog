# Architecture Overview: PoC & Production

This document explains the complete architecture of the Anonymous Onion Blog across both environments:
- **Part 1:** The **Local PoC** (`poc/`), which runs the entire system offline on a private Docker Tor network and tests every attack and failure scenario.
- **Part 2:** The **Production Deployment** (`ops/` + Debian 13 VPSes + Qubes/Tails workstation), designed to be **as-code, stateless, and simple**.

---

## 1. Threat Model & Core Invariants

The adversary is a **nation-state actor** capable of Tor-layer and web-layer DDoS floods, guard-discovery floods, server seizure (disk and VPS RAM), ISP traffic correlation, compromising a single front, stealing onion keys, and forensic metadata analysis.

### Non-Negotiable Security Invariants

1. **No single front holds irreplaceable secrets:** Every front is disposable. Its public instance onion key (`hs_ed25519_secret_key`) and EndGame cookie `KEY`/`SALT`/`MASTER_KEY` are generated fresh at every boot on RAM `tmpfs` (`/run/onion`) and never written to disk.
2. **No backend behind fronts:** The blog is 100% static HTML/CSS built by Hugo on an offline workstation and served directly by nginx on each front. No database, no CMS, no reader input, no JavaScript.
3. **Zero public listening ports & strict outbound filtering:** Every VPS drops all inbound IPv4/IPv6 traffic AND defaults outbound `nftables` to `policy drop`, permitting clearnet egress **only** for `meta skuid "debian-tor"` (plus NTP/NTS). All application systemd units (nginx, Python daemons, vanguards, Onionbalance) also enforce `IPAddressDeny=any` + `IPAddressAllow=localhost`. All administration goes over per-machine client-authorized Tor v3 admin onions.
4. **Strict per-machine & per-process isolation:** No server holds credentials that unlock any other server. Every machine has unique SSH keys (`admin`, `inbox`), a unique Tor v3 X25519 client-auth keypair, `DisableForwarding yes`, `internal-sftp -P symlink,hardlink`, and a pinned SSH host key (`StrictHostKeyChecking yes`). On fronts, `tor-admin.authcookie` is `CookieAuthFileGroupReadable 0` so `www-data` cannot access the admin Tor control port.
5. **Operator role separation (Anti-Dread rule):** No machine that builds, packages, or uploads content ever holds the Identity PGP key or Onionbalance master/backup keys. Vault key custody uses atomic `promote-backup` on address moves so compromised keys are permanently archived as non-exportable.
6. **Unplanned balancer loss = key stolen:** Any crash, unexpected reboot (`boot_id` change), rogue intro point in the master descriptor, or timeout on the balancer alerts the operator (`watch` does not auto-latch without confirmation unless `--auto-latch` is set) and triggers a confirmed address move to the offline backup onion key. Only an explicit 600 s planned-reboot window permits re-provisioning the live master key.
   - *Residual risk note:* Because persistent SSH host keys and admin onion keys live on disk, an adversary who obtained a disk snapshot at *any* earlier time could impersonate the balancer during a future planned-reboot window. Mitigate in production with ephemeral per-boot balancer host keys verified out-of-band via the provider console, or remote offline LUKS unlock.
7. **Timing, metadata & full-site signature integrity:** All Hugo builds run in UTC with `SOURCE_DATE_EPOCH`, `source.md` front-matter is allowlisted and comments stripped, dates render day-only (`YYYY-MM-DD`), nginx disables `ETag` and clears `Last-Modified`, images are stripped with `mat2`, every post ships `source.md.asc`, and every bundle ships a clear-signed `MANIFEST.txt.asc` covering SHA-256 digests of **all** published files (including rendered HTML). Fronts verify uploads TOCTOU-safely (`O_NOFOLLOW` copy into root-owned private staging, `rejected/` outside chroot) and activate simultaneously on fixed UTC slot boundaries (`00:00 UTC` in production, `300 s` in PoC).

---

## 2. How Load Balancing & End-to-End Request Routing Work

### The Key Concept: Onionbalance Is a Descriptor Publisher, NOT a Proxy

Unlike HAProxy, nginx, or Cloudflare, **the `balancer` VPS never sits in the traffic path and never handles a single byte of reader HTTP traffic.** It works at Tor's directory (HSDir) layer — closer to **DNS round-robin** than a reverse proxy:

1. **Each front (`front1`–`front4`) runs its own Tor onion service** with a random, boot-ephemeral instance address (e.g., `front1_inst.onion`), establishes **3 Tor Introduction Points**, and publishes its own instance descriptor to Tor HSDirs.
   - Each front sets `HiddenServiceOnionbalanceInstance 1` and `MasterOnionAddress <master>.onion` in `/run/onion/instance/ob_config`, telling its Tor daemon to accept incoming connections addressed to `<master>.onion`.
2. **The `balancer` holds ONLY the master onion private key (`/run/ob/master.key` in RAM `tmpfs`)** and knows the 4 fronts' instance addresses (`config.yaml`).
   - Periodically, Onionbalance fetches all 4 fronts' instance descriptors from Tor's HSDirs.
   - It picks **2 introduction points from each front (`2 × 4 = 8` total)**, merges them into **one Master Descriptor**, signs it with `master.key`, and uploads it to the HSDirs for `<master>.onion`.
3. **Clients load-balance themselves:** When a reader connects to `<master>.onion`, Tor Browser downloads that 8-point Master Descriptor and **picks 1 introduction point at random** (~25% chance per front). The reader then connects **directly over Tor to that chosen front**.
   - Under DDoS, floods hit the 4 disposable fronts and their introduction points — the `balancer` has no public `.onion` and never sees reader traffic.
   - If one front is seized or goes down, Tor Browser automatically retries another introduction point from the remaining 3 fronts.

### Step-by-Step Reader Journey (Beginning to End)

```mermaid
sequenceDiagram
    autonumber
    participant Bal as balancer (Onionbalance)<br/>No public onion, NO reader traffic
    participant HSDir as Tor HSDirs<br/>(Distributed Directory)
    participant IP as Intro Point<br/>(owned by front2)
    participant RP as Rendezvous Point<br/>(random Tor relay)
    participant R as Reader<br/>(Tor Browser)
    participant F2Tor as front2: tor-public<br/>(Vanguards + IntroDoS)
    participant F2Ngx as front2: EndGame nginx<br/>(127.0.0.1:8080 + Lua + Rust Captcha)
    participant Disk as front2: Static Files<br/>(/var/lib/poc/site/current)

    Note over Bal,F2Tor: Background Control Plane (continuous, off the reader data path)
    F2Tor->>HSDir: Publish instance descriptor (3 intro pts)
    Bal->>HSDir: Fetch all 4 fronts' instance descriptors
    Bal->>HSDir: Publish signed Master Descriptor (8 intro pts: 2 per front)

    Note over R,Disk: Step 1 — Discovery & Load Balancing
    R->>HSDir: Lookup <master>.onion descriptor
    HSDir-->>R: Master Descriptor (8 intro pts across front1..front4)
    Note right of R: Tor Browser randomly picks 1 of 8 intro pts<br/>(e.g., an intro point belonging to front2)

    Note over R,F2Tor: Step 2 — Introduction & Rendezvous (Direct Reader ↔ front2)
    R->>RP: Build 3-hop circuit & register rendezvous cookie
    R->>IP: Send INTRODUCE1 (names RP + cookie)
    Note over IP: Tor IntroDoS rate limit<br/>(30 req/s, burst 120)
    IP->>F2Tor: Forward INTRODUCE2 (accepted via ob_config MasterOnionAddress)
    F2Tor->>RP: Build 3-hop circuit via Vanguards (L1/L2/L3) & join RP
    Note over R,F2Tor: End-to-end encrypted 6-hop Tor circuit established (Reader ↔ front2)

    Note over R,F2Ngx: Step 3 — EndGame Queue & No-JS Rust Captcha
    R->>F2Tor: GET / HTTP/1.1 (Host: <master>.onion)
    F2Tor->>F2Ngx: PROXY protocol header (synthetic IPv6 circuit ID) + HTTP GET /
    Note over F2Ngx: Per-circuit & per-cookie limit_req (8 r/s)<br/>Flooders → CLOSECIRCUIT on 127.0.0.1:9051 + HTTP 444
    F2Ngx-->>R: 200 queue.html + Refresh: 5–20s + Set-Cookie: dcap=AES-GCM(queue|ts|circuit_id)
    R->>F2Ngx: Auto-refresh GET / (same circuit + dcap queue cookie)
    F2Ngx-->>R: 200 No-JS Rust captcha form + Set-Cookie: dcap=AES-GCM(cap_not_solved|ts|circuit_id|ans)
    R->>F2Ngx: POST / (captcha answer + dcap cookie)
    F2Ngx-->>R: 302 / + Set-Cookie: dcap=AES-GCM(captcha_solved|ts)

    Note over R,Disk: Step 4 — Static Blog Serving (Zero Backend, Zero Access Logs)
    R->>F2Ngx: GET / (with valid captcha_solved dcap cookie)
    F2Ngx->>Disk: Read /var/lib/poc/site/current/index.html
    Disk-->>F2Ngx: Static HTML/CSS (activated simultaneously at 00:00 UTC)
    F2Ngx-->>R: 200 HTML (Server/ETag/Last-Modified stripped, access_log off)
```

### What Happens at Each Layer Along That Path

1. **Circuit-ID export (Tor → nginx):** `tor-public` runs `HiddenServiceExportCircuitID haproxy`, prepending a HAProxy PROXY protocol header on `127.0.0.1:8080` that encodes Tor's 32-bit global circuit ID inside a synthetic IPv6 address (`fc00:dead:beef:4dad:0:0:<hi>:<lo>`). nginx never sees any reader IP, yet can rate-limit individual Tor circuits (`8 r/s`, burst `10`) and call `CLOSECIRCUIT <id>` over `127.0.0.1:9051` to tear down flooding circuits immediately.
2. **Per-front isolated EndGame secrets:** Each front generates its own `MASTER_KEY` and `SALT` on RAM `tmpfs` (`/run/onion/endgame/secrets.conf`) at boot, and encrypts `dcap` cookies using OpenSSL CSPRNG nonces (`random.bytes(32)`). If Tor later switches a reader to a different front (say `front4`), `front4` cannot decrypt `front2`'s cookie and serves a fresh captcha — this is intentional so seizing one front never allows minting cookies for the other fronts.
3. **Three separate traffic planes (complete isolation):**
   - **Public reader plane:** `Reader → Tor → front tor-public (80) → EndGame nginx (127.0.0.1:8080) → static files`.
   - **Balancer health plane:** `balancer Tor (ClientOnionAuthDir) → front tor-admin health onion (80) → health.py (127.0.0.1:8081)` (isolated Tor daemon so public floods cannot starve health checks).
   - **Operator admin/upload plane:** `blog-admin (Tor over bridges) → front/balancer tor-admin admin onion (22) → sshd (127.0.0.1:22)` (client-authorized Tor v3 + pinned SSH host keys + SFTP-only chroot for `inbox`).
4. **End-to-end content authenticity:** Even if an adversary compromises a single front and tries to serve modified HTML, careful readers verify `/address.txt.asc` against the pinned offline **Identity key** and `/MANIFEST.txt.asc` + `<post>/source.md.asc` against the certified **Content key** (`gpgv --keyring`).

---

## 3. Part 1 — Local PoC Architecture (`poc/`)

The PoC replicates the full production topology inside isolated Docker containers on an **offline private Tor network** (`poc_tornet`), with zero routes to public Tor or clearnet.

```mermaid
flowchart LR
    subgraph EgressNet["Build-Time Only (poc/egress)"]
        Egress["egress container\nTor via user bridges\nSOCKS + HTTP proxy"]
    end

    subgraph PrivateTorNet["Docker Network: poc_tornet (internal: true, NO internet)"]
        Auth["auth1, auth2, auth3\n(3 Directory Authorities)"]
        Relays["relay x15\n(Guard + HSDir relays)"]

        subgraph Fronts["Front Fleet (2 vCPU / 4 GB cap each)"]
            F1["front1"]
            F2["front2"]
            F3["front3"]
            F4["front4"]
        end

        Bal["balancer (1 vCPU / 2 GB)\nTor + Onionbalance 0.2.4 + guard.py"]
        BalB["balancer-b (profile: move)\nStandby for s7 address move"]
        OpAdmin["op-admin\nTor client + SSH/SFTP\nPer-host keys + known_hosts"]
        Reader["reader\nTor client + measure.py"]
        Rogue["rogue (profile: rogue)\nCloned key / hijack test"]
    end

    subgraph OfflineOps["Network: none (Air-Gapped Containers)"]
        OpBuild["op-build\nHugo + mat2 + leakcheck"]
        OpSign["op-sign\nContent PGP key"]
        OpVault["op-vault\nIdentity PGP + Master & Backup keys"]
    end

    Host["Host Runbooks / ops/blogctl\n(simulates Qubes qrexec pipes)"]
    Host -.->|"docker exec pipe"| OpBuild & OpSign & OpVault & OpAdmin
    OpAdmin -->|"Tor client-auth SSH/SFTP"| Fronts & Bal & BalB
    Bal -->|"Tor client-auth health poll"| Fronts
    Reader -->|"Master .onion"| Relays --> Fronts
```

### PoC Container Roles

| Container(s) | Network | Disk vs. `tmpfs` | Processes |
|---|---|---|---|
| `egress` (separate compose) | Host egress via bridges | Ephemeral | Tor client (bridges only from `~/.local/share/onion-poc/bridges.conf`) + HTTP/SOCKS proxy used only by `poc/bin/build.sh` and `poc/endgame/fetch.sh`. |
| `tornet-init`, `auth1`–`auth3`, `relay` (×15) | `poc_tornet` (`internal: true`) | Shared volume `/etc/poc/tornet` | Private `TestingTorNetwork 1` consensus (`client.conf` mounted read-only into all Tor nodes). |
| `front1`–`front4` | `poc_tornet` | `/run/onion` (`tmpfs`, 256 MB): ephemeral `instance` & `health-onion` keys, EndGame secrets/challenges, `closecircuit.sock`, capped logs. `/var/lib/poc` (persist): `admin-onion` key, isolated onion SSH host key (`ssh/ssh_host_ed25519_key`, root-owned), `health-balancer.auth` (public), `content.gpg`, `master_address`, signed site releases. | `tor-public` (port 80 → nginx 8080, HAProxy circuit ID export, IntroDoS, `POW_QUEUE=0` default), `vanguards` (`0.4.0-dev1` with narrow `HSSR_JOINED` patch), `tor-close-proxy` (`CLOSECIRCUIT`-only socket), `tor-admin` (isolated process: SSH 22 + ephemeral health 8081), `nginx` + EndGame Lua + Rust `endgame-captcha`, `endgame-helper`, `sshd` (`PermitRootLogin no`, forced-command `ops` + chrooted SFTP-only `inbox`), `activate.py`, `health.py`, `selfcheck.py`. |
| `balancer` (& `balancer-b`) | `poc_tornet` | `/run/ob` (`tmpfs`, 64 MB in PoC / 128 MB in prod): `master.key`, `config.yaml`, all logs. `/var/lib/poc` (persist): `admin-onion` key, isolated onion SSH host key (`ssh/ssh_host_ed25519_key`), `health-client-auth/`, `fronts.json`, **`dropped.json`** & **`guard_state.json`** (persist across reboots). | `tor` (Socks 9050, Control 9051, admin onion), `sshd` (127.0.0.1:22, `PermitRootLogin no`, forced-command `ops`), `guard.py`, `onionbalance` (`autostart=false` until `master.key` is provisioned into tmpfs). |
| `op-build`, `op-sign`, `op-vault` | `none` | Named volumes per compartment | Pure air-gapped CLIs (`publish.py`, `sign.py`, `vault.py`). Never touch the network. |
| `op-admin` | `poc_tornet` | `/home/op` (persist), `/run/op-admin` (`tmpfs`) | Tor client with per-machine `.auth_private` keys, OpenSSH client with `StrictHostKeyChecking yes` + pinned `known_hosts`, `inventory.json`, `state/balancer_status`. |
| `reader`, `rogue` | `poc_tornet` | `reader` holds only `identity.gpg` | Automated measurement, captcha solver test helper (`endgame_cookie.py`), and stolen-key/master-hijack fault injection. |

### Inside a Front Node (Request & Defense Path)

```mermaid
flowchart LR
    T["tor-public\n(IntroDoS + PoW Queue\n+ MaxStreams=10\n+ Vanguards)"] -->|"PROXY protocol\n(fc00:dead:beef:4dad::circuit_id)"| N["nginx 127.0.0.1:8080\n(limit_req circuits & capcookie)"]
    N -->|"access_by_lua\ncap.lua"| Q{"Valid AES-256-GCM\ndcap cookie?"}
    Q -->|"None"| Queue["Queue page\n(Refresh 5–20s)"]
    Q -->|"Queue done"| Cap["No-JS Rust Captcha\n(/run/onion/endgame/challenge.lua)"]
    Q -->|"Bad / Flood"| Kill["CLOSECIRCUIT via tor-close-proxy\n+ block cookie (1h cap) + HTTP 444"]
    Q -->|"Solved"| Static["Static Site\n/var/lib/poc/site/current\n(read-only HTML/CSS/signatures)"]
```

> **EndGame ban-list bounding (`blocked_cookies` vs. `consumed_challenges`):** Consumed challenge nonces (90-second TTL) and banned cookies (capped at `ENDGAME_BAN_MAX_TTL = 3600s` / 1h, trading a 1h ban window for bounded `shared_dict` residency rather than 7-day LRU pinning) live in separate OpenResty `lua_shared_dict` zones (`consumed_challenges` and `blocked_cookies`), swept every 5 seconds on worker 0 and incrementally (`flush_expired(128)`) on writes.

---

## 4. Part 2 — Production Deployment Architecture (Stateless & As-Code)

Production mirrors the exact verified PoC architecture, replacing Docker Compose with **5 independent Debian 13 VPSes** managed declaratively from a **Qubes OS + Whonix** (or **Multi-Device Tails**) workstation via `ops/blogctl`.

### Key Architectural Differences: PoC vs. Production

| Layer | Local PoC (`poc/`) | Production (`ops/` + VPSes) |
|---|---|---|
| **Tor Network** | Private `tornet` (`TestingTorNetwork 1`) | Public Tor network (all testnet directives stripped) |
| **Process Supervision** | `supervisord` inside containers | Native hardened `systemd` units (`LimitCORE=0`, `LimitNOFILE=1048576`, `RequiresMountsFor=/run/onion`) |
| **OS Hardening** | Shared host kernel (untestable in Docker) | Full Debian 13 hardening via `cloud-init` / `install.sh`: swap off & masked, volatile `journald`, `rsyslog` disabled, `limits.conf`, BBR + kernel `sysctl`, zero-inbound `nftables` |
| **EndGame `cap.lua` RNG** | OpenSSL `random.bytes(32)` CSPRNG (`RAND_bytes` checked) | OpenSSL `random.bytes(32)` CSPRNG (`RAND_bytes` checked, verified by `bootstrap-bundle`) |
| **Vanguards** | `num_layer2_guards=4`, `num_layer3_guards=4` | `num_layer2_guards=4`, `num_layer3_guards=8` |
| **Onionbalance** | `onionbalance ... --is-testnet` | `onionbalance -i 127.0.0.1 -p 9051 -c /run/ob/config.yaml -v info` |
| **Content Activation Slot** | `300 s` (5 min) | **`86400 s`** (simultaneously at `00:00 UTC` daily) |
| **Balancer Loss Timeouts** | Admin `180 s`, Republish `90 s` (`3×30s`) | Admin `1800 s` (30 min), Republish auto-calibrated `3× observed` (~`2700 s`) |
| **Workstation Separation** | 4 Docker containers + host pipes | 4 Qubes AppVMs + `dom0` `qrexec` policy (every vault call = `ask`), or 2 air-gapped + 1 online Tails USB |
| **Fleet State Management** | Imperative PoC runbooks | **Declarative `fleet.json`** (public data only) + `ops/blogctl diff` / `apply` + disposable `cloud-init` VPSes |

### Operator Compartment Boundaries (Qubes OS + Whonix)

```mermaid
flowchart LR
    subgraph Offline["Air-Gapped Qubes (NetVM: None)"]
        B["blog-build\nNo keys\nHugo + mat2 + leakcheck"]
        S["blog-sign\nContent PGP key\nDetached post & bundle sigs"]
        V["blog-vault\nIdentity PGP key\nLive master.key\nOffline backup.key"]
    end

    subgraph Online["Dedicated sys-whonix-blog (Tor Bridges Only)"]
        A["blog-admin\nops/blogctl + fleet.json\nPer-VPS SSH & .auth_private\nPinned known_hosts"]
    end

    B -->|"qrexec allow\nBuildFetchTar (air-gapped pull!)"| S
    A -->|"qrexec allow\nBuildSite"| B
    A -.->|"qrexec ASK (+address_txt_asc only)\nBuildWriteFile"| B
    A -.->|"qrexec ASK (dom0 + in-qube manifest diff!)\nSignBundle"| S
    A -.->|"qrexec ASK (dom0 prompt!)\nVaultExportMaster / Backup / SignStatement (--derive)"| V
    A -->|"Tor Admin SSH / SFTP"| VPS["5 Debian 13 VPSes"]
```

### Cryptographic Key Hierarchy

```mermaid
flowchart TD
    ID["Identity OpenPGP Key (Ed25519)\nLives ONLY in offline blog-vault\nFingerprint pinned by readers"]
    ID -->|"Certifies"| Content["Content-Signing OpenPGP Key (Ed25519)\nLives ONLY in offline blog-sign"]
    ID -->|"Clear-signs"| Addr["/address.txt.asc\n(current, backup, supersedes)"]

    Content -->|"Detached-signs"| Post["<post>/source.md.asc\n(verified by readers)"]
    Content -->|"Detached-signs"| Bundle["bundle-N.tar.sig\n(verified by gpgv on each front)"]

    VaultMaster["Live master.key (Ed25519 v3)\nVault + Balancer tmpfs ONLY"]
    VaultBackup["Offline backup.key (Ed25519 v3)\nVault ONLY until address move"]

    VaultMaster -.->|"Publishes master descriptor"| MasterOnion["Current Master .onion"]
    VaultBackup -.->|"Pre-announced in /address.txt.asc"| BackupOnion["Pre-Announced Backup .onion"]
```

---

## 5. Automated Detection & Failure Recovery Flows

### Stolen Front Key Detection & Bounded Clone Window (`selfcheck.py` + `guard.py` + `rekey-fronts`)

Automated detection separates active fighting/forks from benign Tor restarts and DDoS outages, while enforcing a strict fleet availability floor (`--min-active-fronts 2`):

1. **Balancer-independent fork & oscillation detection (`DROP_DESCRIPTOR_FORK` / `DROP_INTRO_ANOMALY`):** `guard.py` persists per-period baselines in `/var/lib/poc/guard_state.json`. A lower-revision descriptor introducing **unseen** intro points across 2 consecutive checks (`DROP_DESCRIPTOR_FORK` — ignoring stale HSDir copies of previously seen intro points) or active **oscillation** between disjoint intro sets (`DROP_INTRO_ANOMALY`) drops the front even if its `/status` endpoint is spoofed. **Every** drop (including `DROP_SELF_REPORTED_MISMATCH`) obeys the `--min-active-fronts` floor (alerting instead of draining the fleet).
2. **Front self-check (`DROP_SELF_REPORTED_MISMATCH` / `DROP_UNREPORTED_INTRO_POINTS`):** Each front's `selfcheck.py` compares its `tor-public` intro points against the HSDir descriptor via `tor-admin`. `guard.py` validates `checked_at` freshness (treating stale `/status` older than `GUARD_MAX_HEALTH_AGE_S` as unreachable). Legitimate `tor-public` restarts with fresh honest `/status` emit `ALERT_INTRO_RESET` and advance the baseline without dropping.
3. **Timeout-only protection (M1):** While a front's `/status` is unreachable or stale under flood, `guard.py` never auto-drops on missing health or non-oscillating intro rotation alone (emitting `ALERT_INTRO_RESET` on full resets instead).
4. **Honest cryptographic limit & daily re-key mitigation (M-5):** A live RAM seizure of a front VPS that obtains both the ephemeral instance key and the ephemeral health key, suppresses the original front (so no fork/oscillation occurs), and gradually rotates intro points while spoofing `/status` cannot be distinguished by passive HSDir observation alone. To bound the lifetime of any such silent clone to `<= 24 hours`, production deploys `onionblog-rekey.timer` (`ops/blogctl --mode prod rekey-fronts`), which rotates each front's ephemeral instance key one at a time daily, immediately evicting any cloned instance from Onionbalance.

### Balancer Loss & Address-Move State Machine

```mermaid
stateDiagram-v2
    [*] --> Healthy: Initial provision
    Healthy --> PlannedWindow: blogctl reboot-balancer\n(opens 600s window)
    PlannedWindow --> Healthy: Reboot returns <=600s\nvault pipes master.key to tmpfs\nwindow immediately cleared
    PlannedWindow --> Compromised: Window expires (>600s)
    Healthy --> Compromised: watch detects admin SSH loss\nOR missed descriptor republish
    Compromised --> Compromised: Any master.key reprovision\nREFUSED (exit 3)
    Compromised --> NewAddress: blogctl move-address --confirmed --target <new-balancer>\n(boot fresh balancer + load backup.key\n+ rekey all fronts + rotate backup\n+ sign new address.txt.asc + publish + burn old)
    NewAddress --> Healthy: Destroy old balancer VPS
```

---

## 6. Stateless Fleet-as-Code Lifecycle

Because fronts hold no master/identity/content keys (only an ephemeral tmpfs `instance` key, an ephemeral tmpfs `health-onion` key, a per-front persistent `admin-onion` key, an isolated onion SSH host key, and the latest signed static bundle):
- **No configuration drift:** All server OS settings, firewall rules, systemd units, and EndGame configs are generated reproducibly by `ops/blogctl cloud-init` / `bootstrap-bundle`.
- **Single source of truth (`fleet.json`):** Declares the exact desired fronts, balancer, pinned SSH host keys, and defense policy — with **zero private keys inside**.
- **Stateless replacement instead of fragile patching:** To refresh OS packages or replace a seized front, boot a fresh Debian 13 VPS with the generated `cloud-init` YAML, swap the node's public entry in `fleet.json`, run `ops/blogctl apply --spec fleet.json --out ./lockdown`, execute the generated `apply-public-<name>.sh`, and destroy the old VPS.
