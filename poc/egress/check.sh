#!/usr/bin/env bash
set -euo pipefail

# 1. Verify SOCKS5 proxy routes through Tor
resp="$(curl -sS --max-time 120 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip)"
if ! printf '%s' "$resp" | grep -q '"IsTor":true'; then
    echo "FAIL egress: Tor check did not return IsTor:true: $resp" >&2
    exit 1
fi

# 2. Verify at least one Bridge line is configured in container
bridge_count="$(docker exec egress grep -c '^Bridge ' /etc/tor/bridges.conf || true)"
if [[ -z "$bridge_count" || "$bridge_count" -lt 1 ]]; then
    echo "FAIL egress: /etc/tor/bridges.conf has fewer than 1 Bridge line ($bridge_count)" >&2
    exit 1
fi

# 3. Verify every outbound established TCP connection goes to a configured bridge IP
ss_out="$(docker exec egress ss -Htn state established)"
bridges_content="$(docker exec egress grep '^Bridge ' /etc/tor/bridges.conf)"

python3 - "$ss_out" "$bridges_content" <<'PY'
import re
import sys

ss_out, bridges = sys.argv[1], sys.argv[2]

def extract_ip(addr_port: str) -> str:
    # Handle [ipv6]:port, ipv4:port, or [::ffff:ipv4]:port
    if addr_port.startswith("["):
        ip = addr_port.split("]", 1)[0][1:]
    else:
        ip = addr_port.rsplit(":", 1)[0]
    if ip.startswith("::ffff:"):
        ip = ip[len("::ffff:"):]
    return ip

def extract_port(addr_port: str) -> str:
    if addr_port.startswith("["):
        return addr_port.split("]:", 1)[1]
    return addr_port.rsplit(":", 1)[1]

outbound_ips = []
for line in ss_out.splitlines():
    parts = line.split()
    if len(parts) < 4:
        continue
    local, peer = parts[2], parts[3]
    local_ip = extract_ip(local)
    local_port = extract_port(local)
    peer_ip = extract_ip(peer)
    # Ignore loopback IPC (e.g. tor <-> lyrebird) and inbound SOCKS clients on :9050
    if peer_ip in ("127.0.0.1", "::1") or local_port == "9050":
        continue
    outbound_ips.append(peer_ip)

if not outbound_ips:
    print("FAIL egress: no outbound established TCP connections found in egress container", file=sys.stderr)
    sys.exit(1)

for ip in outbound_ips:
    # Check exact IP appearance in bridges.conf (either bare IPv4 or bracketed/bare IPv6)
    if ip not in bridges:
        print(f"FAIL egress: established remote IP {ip} not found in bridges.conf", file=sys.stderr)
        sys.exit(1)
PY

echo "PASS egress"
