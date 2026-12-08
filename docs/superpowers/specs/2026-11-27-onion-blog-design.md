# Anonymous onion blog: design

Date: 2026-11-27
Status: approved by the owner on 2026-11-27
Repo note: this file is deliberately **not committed**. Git commits stamp a name, email and
time zone, and the owner must stay anonymous (see "Operator anonymity").

## 1. Intent

The owner wants to run a blog that exists only as a Tor onion service and to stay anonymous as
its author. They assume a nation state is the adversary. **The main goal is staying up under
floods (DDoS).** Preventing break-ins and protecting location and identity matter too, but they
rank below flood resistance in the owner's priorities. The owner asked for an **assume breach**
posture: plan as though any single machine can be seized, read by whoever hosts it, or watched
at the network level, and make each of those losses survivable.

The owner chose **Onionbalance** and **EndGame**. Everything else (site technology, hosting
layout, tooling) was left to us.

Work happens in two phases:

1. **PoC (this design's build scope):** the whole architecture runs locally in Docker on a
   private Tor network, with every attack and failure scenario played out and measured.
2. **Production (designed here, built later under its own plan):** the same architecture on
   rented servers, set up and run from an anonymous workstation.

## 2. Threat model

The adversary is a nation state that can:

- **flood the site** at two layers:
  - the Tor layer (introduction and rendezvous requests, which EndGame never sees);
  - the web layer (HTTP requests over established circuits);
- **use floods to find servers.** Forcing many new circuits is how guard-discovery attacks work;
- **seize any server**, or compel its hosting provider to image disks and, on a VPS, RAM;
- **watch ISPs**, both the servers' and the owner's, and try to match traffic timing between them;
- **compromise a front** and serve tampered content or exploits to some share of readers;
- **steal an onion key** and hijack the address. This happened to Dread in October 2026, once
  through a human packaging error and once, reportedly, through the GoBalance key-recovery flaw;
- **work backwards from anything published**, using metadata, timestamps, time zones and
  writing style.

Accepted limits (stated to the owner; the design reduces but cannot remove them):

- An adversary who specifically targets the owner and can watch both the owner's connection and
  the servers may still match the traffic.
- Writing style can identify an author.
- One human mistake can undo the rest.
- A VPS provider that is compelled to act can read the RAM of a running machine, so keeping a
  secret only in memory protects against cold seizure, not against a live snapshot.

## 3. Goals, non-goals, anti-goals

**Goals**

- Readers can reach the blog during floods at both layers, and losing any one front doesn't
  take it down.
- Losing any single machine to seizure is survivable. A seized front gives away nothing that
  isn't already public, apart from its own disposable key. A seized balancer costs the address,
  and a signed procedure recovers from that.
- No server, payment or connection leads back to the owner.
- Nothing the blog publishes leaks identifying metadata.
- Every scenario in §8 runs and is measured in the PoC before any production spending.

**Non-goals**

- Comments, accounts, search, contact forms, or anything else that accepts reader input.
- A clearnet mirror or Onion-Location header.
- I2P.
- Serving readers who can't get past a no-JS captcha. The captcha is part of the flood defense.

**Anti-goals** (failure even if it "works")

- Any secret that lets an attacker impersonate the site lives on a machine that also builds,
  packages or publishes anything. This is the Dread lesson.
- Any machine holds credentials that unlock another machine.
- Running GoBalance, or any code from an EndGame copy that hasn't been read line by line.
- Running flood tests against the public Tor network. They would hit volunteers' relays.
- The PoC putting anything that ends up in production on this (non-anonymous) machine: keys,
  real posts, or real addresses.

## 4. Constraints

- **Onionbalance:** the Tor Project's implementation, v0.2.4 (packaged in Debian 13). It
  supports only C tor. It **does not carry Tor's proof-of-work (`pow-params`) into the master
  descriptor**, so PoW can't protect the master address. The Tor Project's own advice is to
  pick PoW or Onionbalance. The owner chose Onionbalance. The older 8-backend ceiling is
  reported in docs; sources conflict on whether the real limit is now the descriptor size. The
  PoC must confirm how many intro points actually reach the master descriptor with 4 fronts.
- **EndGame:** no clearly official public source exists. The project says to trust only the
  signed `EndGameV3.tar.gz` from Dread, verified against /u/Paris's key. Dread's addresses were
  taken over in October 2026. V3 bundles GoBalance (excluded, see §5) and a Tor patch
  (`minwork.patch`, a fixed minimum PoW effort). That patch doesn't work behind Onionbalance,
  because readers never learn PoW is required, so it is excluded too.
- **Vanguards:** C tor 0.4.8 has vanguards-lite built in. Full vanguards needs the external
  `vanguards` add-on, which has known interaction bugs with some 0.4.8.x releases (tor#40892,
  a conflux bug). The PoC must test whatever tor version is chosen together with the add-on.
- **Budget and time:** about $80–150 a month, paid in Monero, and about 2 hours a week of
  upkeep (owner accepted).
- **PoC machine:** Debian 13 under WSL2 on Windows, Docker 26.1.5, Compose 2.26.1,
  12 CPUs, ~23 GB RAM. Not anonymous; treat it as known to the adversary.
- **Kernel tuning:** EndGame's sysctl and kernel hardening can't be exercised in containers,
  because they share the host kernel. They are production-only items.

## 5. Approaches considered

### 5.1 Balancer

| Option | Trade-off | Verdict |
|---|---|---|
| **Tor Project Onionbalance** | Maintained, unaffected by the GoBalance flaw, Debian-packaged. No PoW on the master address. | **Picked** (owner's tool; safe choice) |
| GoBalance (EndGame's fork) | Scales further. Key-recovery flaw disclosed 2026-10-08, no official fix as of the last reports. No PoW support found in its descriptor code either. | Rejected |
| Single onion with Tor PoW, no balancer | PoW works fully, but one front means one point of failure and seizure takes the site down. | Rejected (owner wants Onionbalance) |

### 5.2 Site technology (owner delegated)

| Option | Trade-off | Verdict |
|---|---|---|
| **Static site (Hugo), files served by the fronts themselves** | Nothing behind the fronts to flood or break into. A seized front holds only public data. No reader input features. | **Picked** |
| CMS (WordPress/Ghost) behind the fronts | Comments and editing in the browser, but adds a backend that becomes the weak point, plus a database and login surface. | Rejected |

Hugo runs only on the owner's workstation, so its own attack surface barely matters; it was
chosen because it's widely used.

### 5.3 PoC network

| Option | Trade-off | Verdict |
|---|---|---|
| **Private Tor network in Docker** | Fully offline. Safe to flood and to kill containers. Onionbalance's own repo tests against chutney this way. Timings differ from the real network. | **Picked** (owner approved) |
| Public Tor network from Docker | More realistic, but flood tests would hit volunteers, and every test run touches Tor from this machine. | Rejected |

### 5.4 EndGame source

| Option | Trade-off | Verdict |
|---|---|---|
| **V3 from the GitHub copy `akshzyx/EndGame` (pushed 2025-01-14), treated as untrusted** | Newest code (Rust captcha, Lua fixes). Pinned to one commit, trimmed, every kept line read. Must be compared with the signed archive before production. | **Picked** (owner approved) |
| V2 `onionltd/EndGame` (2022-01-28) | Smaller and easier to read, but stale (Debian 10). | Rejected |
| Our own EndGame-style filter | Fully audited, but new code with no history against floods, and not EndGame. | Rejected |

## 6. Production architecture

```
reader (Tor Browser)
   │  master onion address (published by the balancer; master key lives only there)
   ▼
intro points from 4 fronts, mixed into one descriptor
   │
   ├── front A ─┐   each front: tor (public instance onion, circuit-ID export)
   ├── front B  ├─►        → EndGame (nginx + Lua + naxsi + Rust no-JS captcha, per-circuit limits)
   ├── front C  │          → static files on local disk (no backend)
   └── front D ─┘   plus a separate tor process: client-authorized admin onion (SSH/SFTP)

balancer: tor + Onionbalance. No public onion, only a client-authorized admin onion.
          Fetches front descriptors, publishes the master descriptor.

owner workstation (Qubes + Whonix, split into build/sign/admin/vault qubes): writes, builds, signs, uploads, administers. Tor only, via bridges.
```

### 6.1 Machines

- **4 fronts** on 4 providers in 4 countries, plus the **balancer** on a 5th provider.
  Debian 13 everywhere.
- **No listening ports on any public IP.** Tor needs only outbound connections. All admin goes
  through a per-machine admin onion that requires client authorization and runs in its own tor
  process, so a flood on the public onion can't starve admin access.
- **Separate client-auth key and SSH key per machine.** Nothing is shared between machines.
- **Nothing sensitive on disk:** swap off, core dumps off, journald `Storage=volatile`, nginx
  access logs off, tor logs at notice level to RAM.

### 6.2 What each machine holds, and what losing it means

| Machine | Secrets on it | On disk at rest | If seized | If its key is used elsewhere |
|---|---|---|---|---|
| Front | its instance onion key, its EndGame cookie KEY/SALT (both on tmpfs, regenerated at boot); admin onion key + SSH host key (persistent) | public site files, configs | adversary gets a public copy of the blog. Operator drops it from the balancer and adds a fresh front. | rogue front captures a share of readers → must be detected and dropped (§6.6) |
| Balancer | **master onion key** (tmpfs only, re-provisioned by the operator after a *planned* reboot); admin onion key + SSH host key | configs, front address list | **address lost** → run the address-loss procedure (§6.5). **Any unplanned loss counts as seizure** (owner's decision, §6.5). | same as seizure: address lost |
| Owner workstation (split into qubes, §6.7) | vault qube: identity key, live master key copy, backup master key. Signing qube: content-signing key. Admin qube: SSH and client-auth keys. Build qube: none. | encrypted | worst case. Out of scope for automation; covered by owner opsec. | n/a |

Each front gets its **own** EndGame cookie KEY/SALT, so seizing one front can't mint captcha
cookies that work on the others. Cost: a reader whom Tor moves to a different front solves the
captcha again.

A reboot regenerates a front's instance key, which gives it a new instance address. The operator
then updates the balancer's front list. Fronts are disposable by design.

**Residual risk:** the admin onion key and SSH host key persist on disk. With both, a seizer
could impersonate a machine to the operator. This matters most for the balancer, because the
operator sends it the master key. The builder should propose a mitigation, for example having
the operator verify a secret the impersonator can't have before re-provisioning.

### 6.3 Flood defenses (layered)

**Tor layer** (before EndGame sees anything):

- intro points spread across 4 fronts by Onionbalance;
- `HiddenServiceEnableIntroDoSDefense` at intro points;
- PoW defenses enabled on each front's own onion **as queue limits only**
  (`HiddenServicePoWDefensesEnabled`, `QueueRate`, `QueueBurst`). Per the Tor PoW FAQ these
  still limit the queue but don't prioritize behind Onionbalance; keep them only if the PoC
  shows they help;
- `HiddenServiceMaxStreams` with `MaxStreamsCloseCircuit 1`;
- **one public instance onion per front, in one tor process.** EndGame's `torrc2`/`torrc3` are
  tor *clients* for reaching a backend over Tor (`setup.sh` copies them only when a backend
  onion is configured). There is no backend here, so they're dropped. Capacity scales by
  adding fronts, up to the Onionbalance limit, not by adding tor processes per front;
- full vanguards (add-on) on each front's public-onion tor, to resist guard discovery during
  floods. **Kept unless the PoC shows they cost more than 10 percentage points of reader
  success under flood** (scenario 3). The reasoning: the owner ranks staying up above server
  location; fronts are disposable, so a located front is a survivable loss; the balancer runs
  no public onion service, so floods can't be used to locate it; and vanguards on servers
  don't affect the owner's own identity.

**Web layer** (EndGame):

- per-circuit rate limits via `HiddenServiceExportCircuitID haproxy`;
- queue page;
- cookie-based secondary limits;
- no-JS Rust captcha, with a return to the queue after 3 failures;
- naxsi WAF rules.

### 6.4 Content pipeline

1. The owner writes in Markdown and builds with Hugo on the workstation. The build forces:
   - UTC with fixed timestamps;
   - stripped image metadata;
   - no JavaScript;
   - no external resources (fonts, images, CSS from elsewhere).
2. **Publish step (scripted, one way only):**
   - it packages *only* the Hugo output directory;
   - it **refuses to ship anything that looks like a key or credential** (the Paris failure);
   - it adds a monotonically increasing version number;
   - it signs the bundle with the **content-signing key** (OpenPGP).
3. The owner uploads the signed bundle to each front's inbox over that front's admin onion. The
   upload account is SFTP-only, chrooted, and can only write to the inbox.
4. Each front verifies the signature with `gpgv` and rejects older versions (anti-rollback).
   It **activates only at the next fixed slot** (production: once a day at 00:00 UTC), so site
   changes don't line up with the owner's activity. Uploads also happen at times not tied to
   writing.
5. No front trusts another front. A compromised front can't push content anywhere.
6. Every post ships a detached signature, and the site explains how careful readers can verify
   it. This catches a rogue front serving altered posts.

### 6.5 Keys and address-loss recovery

- **Identity key** (OpenPGP, offline only). It signs the content-signing key and the
  **address statement**: the current address plus a pre-announced **backup address**. Readers
  are told to save its fingerprint.
- **Backup master key:** generated offline and **never put on an online machine until it's
  needed.** (Dread's backup was online and was taken over too.)
- **Address loss** (balancer seized, or master key leaked):
  1. bring a fresh balancer online with the backup master key;
  2. publish a new address statement signed by the identity key;
  3. generate a new offline backup.

  A hijacked old address can post a fake "we moved", but it can't sign one.
- **Unplanned balancer loss = key stolen (owner's decision).** A crash, a provider outage, an
  unexplained reboot or an unreachable balancer all trigger the address-loss procedure. That
  holds even if the machine comes back, because a crash can't be told apart from a seizure
  with a RAM copy. Only reboots the operator starts on purpose re-provision the same key. The
  owner accepted the cost: readers follow a move after each unplanned outage, perhaps a few
  times a year. This makes provider stability a selection criterion for the balancer host.
- **"Unreachable" has a definition** (proposal): the admin onion doesn't answer for 30
  minutes, or the master descriptor stops being republished on schedule. The operator confirms
  before moving; nothing moves automatically.

OpenPGP is used because Tails ships it, so readers can verify without installing anything.

### 6.6 Monitoring and detection

- **Self-check on each front:** it compares the intro points its own tor reports
  (control port) with the descriptor actually published for its instance address (fetched
  through a separate tor client). A mismatch means someone else holds its key.
- **Automatic drop:** the balancer polls each front's self-check over a client-authorized onion
  and **drops a front from the master descriptor on an explicit mismatch**. It **does not** drop
  fronts on timeouts alone, because a flood would then shrink capacity. Re-adding a front is a
  manual operator step.
- **Open item for the builder:** how to detect a stolen key when the real front is gone
  (seized), and so can't report. Tor rotates intro points under floods, so "the descriptor
  changed" alone is not a signal. Propose a method; the PoC must test it.
- **Integrity probe:** the operator's weekly checks fetch pages through each instance address
  and compare them with the signed bundle.
- **Weekly upkeep** (~2 h):
  - updates;
  - checking the self-check history;
  - confirming every front serves the current bundle;
  - a rotating drill (one §8 scenario per month, on production).

### 6.7 Operator anonymity

- **Dedicated workstation: Qubes OS with Whonix.** All blog work happens there and nowhere
  else. The §3 anti-goal (no impersonation secret on a machine that builds or publishes)
  applies per qube:
  - **build qube:** Hugo and the publish step; no keys; no network;
  - **signing qube:** content-signing key; no network; split-GPG, so signing happens without
    the key leaving the qube;
  - **admin qube (Whonix):** SSH and client-auth keys; uploads and administration;
  - **vault qube:** identity key, the live master key copy used for re-provisioning, and the
    backup master key; no network. Keys leave only through qrexec to the admin qube, and only
    during a re-provision or a move.

  A Tails-only setup can't separate these roles without extra devices. If the owner can't run
  Qubes, the production plan must cover a multi-device Tails variant.
- **Connection:** Tor through bridges, so the owner's ISP doesn't see Tor use.
- **Paying for servers:**
  - Monero only;
  - every purchase and every login over Tor;
  - a separate made-up identity and email per provider;
  - no SSH key, username or hostname reused anywhere.
- **Timing:** posts go out at scheduled UTC slots (§6.4) that don't reveal the owner's time zone.
- **Writing style:** the owner is warned that it can identify them; tooling can't fix this.

## 7. PoC: what gets built now

### 7.1 Rules

- **Everything is local and throwaway.** No real posts, keys or addresses; nothing carries over
  to production. Production keys are generated on the anonymous workstation.
- **Assume this machine's contents can be read** (Windows telemetry, Defender sample uploads,
  backups of the WSL disk). So nothing *distinctive* is created here: the PoC uses stock
  EndGame visuals, a stock minimal Hugo theme, placeholder text and generic names. The PoC's
  output is a **tested recipe**: runbooks, measurements, the audit note, and the pinned
  upstream versions. On the workstation, the recipe is re-applied by fetching the same pinned
  sources again; files are not copied over from this machine. The production theme, captcha
  branding, error pages and wording are made fresh on the workstation.
- **Audit scope for EndGame:**
  - **EndGame's own code** (Lua, nginx configs, scripts, captcha Rust source) is read line by
    line.
  - **Third-party pieces** (nginx, the Lua module, resty libraries, naxsi) come from Debian
    13 packages wherever they exist.
  - **Anything still bundled** is checked against an upstream release tag or hash, not read line
    by line. If it can't be matched, replace it with the Debian package or drop it.
  - **The Rust captcha's dependencies** are locked by `Cargo.lock`, vendored, checksum-verified,
    and run through `cargo audit`.
- **Downloads of Tor-, Onionbalance-, EndGame- and Hugo-specific code go over Tor**: git,
  cargo and the Debian packages beyond the base image. This keeps "this connection fetched
  EndGame" off the owner's clearnet traffic. Generic base images (`debian:trixie`) can come
  normally.
- **This machine shares the owner's future blog connection (owner confirmed).** So every
  connection from here to the public Tor network, including the PoC's download fetches, goes
  **through bridges**, so the ISP doesn't see Tor use start here. Bridge type is left to the
  builder.
- **Known exposure already on that connection:** on 2026-11-27, research for this design
  contacted GitHub (EndGame and Onionbalance repos), packages.debian.org, monero.observer and
  mallory.ai directly over clearnet. That ties the connection to interest in EndGame and
  Onionbalance on that date. The production plan should weigh this, for example by leaving a
  long gap before launch or using a different connection for production work. No further
  project lookups go out over clearnet from this machine.
- **No traffic from the PoC leaves the private Tor network.** Containers have no route to the
  public Tor network.
- **EndGame:**
  - pin `akshzyx/EndGame` to one exact commit SHA;
  - remove `sourcecode/gobalance`, `tor-patch`, the I2P parts and anything else unused;
  - read every remaining line that runs (Lua, nginx configs, captcha Rust source, scripts)
    and record findings in an audit note;
  - adapt it to serve local static files instead of `proxy_pass` to a backend;
  - don't run its `setup.sh` as-is; use its configs in Dockerfiles.
- **No captcha bypass in any production config path.** If automated tests need to get past the
  captcha, the hook must exist only in a test-only image or build flag that can't ship.

### 7.2 Containers

| Container | Role |
|---|---|
| `tornet` (several) | Private Tor network: 3 directory authorities plus ~8–10 relays (some HSDir), `TestingTorNetwork 1`. Generated by chutney or hand-written. |
| `front1`–`front4` | Debian 13, one tor process for the public instance onion, a separate tor for the admin onion with client auth, EndGame (trimmed V3), static site, SFTP inbox, activation timer (PoC slot compressed, e.g. every 5 min), self-check. Instance key and cookie KEY/SALT on tmpfs. **Capped at 2 vCPU / 4 GB RAM** to match the VPS size the budget buys. |
| `balancer` | Debian 13, tor + Onionbalance 0.2.4. Master key on tmpfs, provisioned at start by `op-vault` through `op-admin`. Polls front self-checks. Capped at 1 vCPU / 2 GB. |
| `op-build`, `op-sign`, `op-admin`, `op-vault` | Simulated workstation, one container per qube in §6.7, with the same key placement and the same rule that only `op-admin` has network access. `op-build`: Hugo and the publish step. `op-sign`: throwaway content-signing key. `op-admin`: uploads and runbooks. `op-vault`: throwaway identity, master and backup keys. |
| `reader` | tor client plus scripted fetches of the master address; records success rate and time to first byte. |
| `flood` | Several tor clients generating (a) intro/rendezvous floods against the master and instance addresses and (b) HTTP floods over established circuits. Strength is configurable. |
| `rogue` | Started on demand with a copy of one front's instance key. |

### 7.3 Layout (proposal)

- `poc/`: compose file, Dockerfiles, configs, scripts.
- `poc/scenarios/`: one runnable script per scenario in §8, each printing pass/fail plus
  measurements.
- `poc/audit/endgame.md`: the EndGame audit note.
- `poc/results/`: measurement output.

## 8. PoC scenarios and success criteria

Each scenario is a script that sets up, runs, measures and prints PASS/FAIL. **The criteria
are fixed here, before any run, so results can't be fitted to them afterwards.**

- **Break level L:** the weakest flood, separately at the Tor layer and the web layer, that pushes
  fresh-reader success below 20% against **one front with every defense off**. It is measured
  once, at the start.
- **Flood scenarios (2, 3)** run at **4 × L** against 4 defended fronts.
- **PASS under flood:**
  - fresh-reader success is at least 80%, where success means reaching the queue or captcha
    page within 60 s;
  - median time to that page is no more than 3× the no-flood baseline.
- **Detection and drop (scenario 5):** within 15 minutes of PoC time.
- **Checkpoint:** after measuring L and the baseline, stop and show the owner the numbers
  before running the rest.

1. **Baseline:** a reader loads the blog through the master address. The master descriptor
   contains intro points from all 4 fronts; record how many intro points made it in.
2. **Web-layer flood:** during an HTTP flood from many circuits, fresh readers still get through
   (queue → captcha → content) within the agreed time, and flooding circuits get cut.
3. **Tor-layer flood:** an intro flood against the master and instance addresses. Measure reader
   success rate and time to first byte with each defense off and on, one at a time (intro DoS
   defense; PoW queue limits). Keep only what measurably helps. Vanguards follow the §6.3 rule
   instead: on, unless they cost more than 10 percentage points of reader success.
4. **Front seizure:** kill `front3` abruptly; reader success stays within the baseline range.
   Inspect `front3`'s filesystem. It must contain:
   - no master key;
   - no credentials for other machines;
   - no reader logs;
   - no instance key or cookie KEY/SALT at rest.
5. **Stolen front key:** `rogue` publishes using `front2`'s key; the self-check reports a
   mismatch and the balancer drops `front2` within the agreed time. Then re-key `front2` and
   re-add it with the runbook. Repeat with `front2` stopped first, to test the builder's method
   for "the real front is gone".
6. **Balancer loss:**
   - **Planned:** the operator reboots `balancer` on purpose and re-provisions the same key from
     `op-vault`; the site stays up throughout.
   - **Unplanned:** kill `balancer` abruptly. The site stays up until the master descriptor
     expires. The runbook detects the loss per the §6.5 definition and treats the key as
     stolen, which leads straight into scenario 7, even when `balancer` is brought back.
7. **Address-loss drill:** treat the master key as stolen. Bring the backup address online from
   the vault and publish a signed address statement. The reader verifies it with the identity
   key, and a forged statement from the "hijacked" old address is rejected.
8. **Content pipeline:** a signed bundle activates on all fronts at the next slot. An unsigned,
   tampered or older bundle is rejected. A compromised front can't push to others.
9. **Leak checks:**
   - the built site has no external URLs, no JS, no image metadata, and only UTC fixed
     timestamps;
   - the publish step refuses a fake key planted in the source tree (the Paris scenario).

The PoC is done when every scenario passes, the EndGame audit note is written, and the
measurements are recorded.

## 9. Decided by the owner

- Flood resistance ranks above every other goal.
- Anonymity is a hard requirement.
- Onionbalance (the Tor Project's) and EndGame, despite the PoW incompatibility.
- About $80–150 a month in Monero and about 2 hours a week of upkeep; 4 fronts plus the balancer.
- PoC in Docker, locally, on a private Tor network.
- EndGame V3 from the GitHub copy, treated as untrusted.
- Unplanned balancer loss counts as key theft and triggers an address move.
- This machine is on the same connection as future blog work, so its Tor use goes through
  bridges.

## 10. Calls made without asking the owner

- Static site with Hugo, served directly by the fronts (owner delegated site technology).
- Fronts are disposable: instance keys and cookie KEY/SALT on tmpfs, regenerated at boot.
- Per-front EndGame cookie keys; readers may solve the captcha again after switching fronts.
- OpenPGP for all signing, `gpgv` on fronts.
- Scheduled activation (daily 00:00 UTC in production) to separate site changes from owner
  activity.
- Pre-announced offline backup address with a signed address statement.
- The balancer drops fronts automatically only on an explicit key-mismatch report, never on
  timeouts.
- PoC downloads of project-specific code go over Tor.
- Design and PoC files kept in this repo but not committed.
- One public onion per front, in one tor process. EndGame's extra tor configs are backend
  clients we don't need.
- Full vanguards stay on unless they cost more than 10 points of reader success under flood.
- Qubes workstation split into build, signing, admin and vault qubes; the PoC mirrors it with
  four containers.
- PASS/FAIL criteria fixed before the first run; checkpoint with the owner after the baseline.
- PoC fronts capped at production VPS size.
- This machine is assumed readable. Nothing distinctive is made here; production re-applies
  the recipe from pinned sources instead of copying files from this machine.
- EndGame audit scope as in §7.1.

## 11. Left to the builder

- Private Tor network tooling (chutney or hand-written configs) and relay count.
- Tor version and vanguards add-on version (test them together, given the known 0.4.8.x bugs).
- How flood traffic is generated inside the private network.
- Detection method for a stolen key when the real front is gone (§6.6).
- Mitigation for the persistent admin-key impersonation risk (§6.2).
- How automated tests get past the captcha without any bypass in production configs.
- Exact Hugo version, theme (minimal, no JS), and the key-pattern list for the publish check.
- Directory layout details beyond §7.3.

## 12. Sources

- Tor Project, PoW FAQ: https://onionservices.torproject.org/technology/security/pow/
- Onionbalance man page (limitations): https://onionservices.torproject.org/apps/base/onionbalance/man/onionbalance/
- Onionbalance design: https://onionservices.torproject.org/apps/base/onionbalance/design/
- Onionbalance in Debian 13: https://packages.debian.org/trixie/onionbalance
- EndGame V3 copy: https://github.com/akshzyx/EndGame
- EndGame V2: https://github.com/onionltd/EndGame
- Dread main key exposure: https://monero.observer/dread-main-onion-private-key-exposed/
- GoBalance flaw: https://thehackernews.com/2026/10/gobalance-flaw-lets-attackers-hijack.html
- GoBalance unofficial patch: https://github.com/kolmteistov/gobalance-patch
- Vanguards spec: https://spec.torproject.org/vanguards-spec/
- Onion service implementations matrix: https://onionservices.torproject.org/dev/implementations/
