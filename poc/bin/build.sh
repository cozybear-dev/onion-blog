#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
COMPOSE_FILE="$POC_DIR/compose.yaml"
RESULTS_DIR="$POC_DIR/results"
VERSIONS_FILE="$RESULTS_DIR/versions.txt"

# 1. Fail closed if egress Tor proxy is down or leaking
bash "$POC_DIR/egress/check.sh"

# 2. Build requested (or all) compose services
docker compose -f "$COMPOSE_FILE" build "$@"

# 3. Record installed versions of tracked packages from built images
mkdir -p "$RESULTS_DIR"

mapfile -t IMAGES < <(
    {
        echo "poc-base"
        docker compose -f "$COMPOSE_FILE" config --images 2>/dev/null || true
    } | awk 'NF' | sort -u
)

tmp_versions="$(mktemp)"
trap 'rm -f "$tmp_versions"' EXIT

{
    echo "# Installed package versions (dpkg-query -W)"
    for img in "${IMAGES[@]}"; do
        if docker image inspect "$img" >/dev/null 2>&1; then
            echo ""
            echo "[$img]"
            docker run --rm --pull=never --network none "$img" sh -c '
                for pkg in tor onionbalance vanguards hugo; do
                    dpkg-query -W "$pkg" 2>/dev/null || true
                done
            '
            if [[ "$img" == "poc-base" ]]; then
                echo ""
                echo "[poc-base: tor --list-modules]"
                docker run --rm --pull=never --network none "$img" tor --list-modules
            fi
        fi
    done
} > "$tmp_versions"

mv "$tmp_versions" "$VERSIONS_FILE"
trap - EXIT
