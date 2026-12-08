# `poc-live/` — Live Public-Tor PoC (Bridge-Only)

A second, standalone PoC that runs the **exact same Onionbalance + EndGame + 4-front + 4-compartment operator stack** as `poc/`, but connected to the **real public Tor network** so you can open the live `.onion` address directly in Tor Browser and test the real queue → no-JS Rust captcha → static blog + PGP verification flow.

## Opsec & Safety Rules (Enforced by Design)

1. **100% Bridge-Only Egress + Internal Network Isolation (`N10`):** All blog/operator/reader containers sit strictly on `live-net` (`internal: true` — zero direct clearnet route, even for a compromised non-Tor process). Only `live-gw` bridges `live-net` and `live-egress`, forwarding dedicated TCP ports exclusively to the `obfs4` bridge endpoints from `~/.local/share/onion-poc/bridges.conf`. Every Tor daemon runs with `UseBridges 1` and `obfs4proxy`. `provision_live.py` and `bridge_gw.py` fail closed if `bridges.conf` is missing.
2. **NO Flood Tests:** There is no `flood` service or flood profile here (per Design §3 — never flood the public Tor network).
3. **Throwaway Keys Only:** All keys generated in `poc-live` are throwaway PoC keys on this non-anonymous host. Never copy them to production.
4. **Zero Extra APT Downloads:** Reuses the already-built `poc-*` images and copies `/usr/bin/obfs4proxy` from `egress-egress:latest` (~0.2 s build).

## Quick Start

```bash
# 1. Bring up the live public-Tor cluster (builds overlays, provisions throwaway keys,
#    loads balancer tmpfs, registers all 4 fronts, publishes v1, prints live .onion URL!)
ops/blogctl --mode live up

# 2. Check live fleet health, balancer, and real public-Tor Master Descriptor intro points
ops/blogctl --mode live status

# 3. Verify every Tor daemon has UseBridges=1 and fetch EndGame's queue page over real public Tor
python3 poc-live/verify_live.py

# 4. Verify cryptographic site integrity (address.txt.asc, MANIFEST.txt.asc, source.md.asc)
ops/blogctl --mode live verify

# 5. Open the printed http://<master>.onion/ URL in Tor Browser!

# 6. Publish a new test post (auto-increments version, activates at next 5-min UTC slot)
ops/blogctl --mode live new-post --title "Live Tor Test" --body "Served over real Tor!"
ops/blogctl --mode live publish

# 7. Tear down cleanly when finished
ops/blogctl --mode live down --all
```
