#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
UPSTREAM_DIR="$SCRIPT_DIR/upstream"
KEPT_DIR="$SCRIPT_DIR/kept"
VENDOR_DIR="$SCRIPT_DIR/vendor"
VENDOR_LUA_DIR="$SCRIPT_DIR/vendor-lua"
PINNED_FILE="$SCRIPT_DIR/PINNED_COMMIT"

PROXY="socks5h://127.0.0.1:9050"
ENDGAME_REPO="https://github.com/akshzyx/EndGame"

# Fail closed if egress Tor client is not healthy.
bash "$REPO_ROOT/poc/egress/check.sh"

# Ensure poc-tools image is present.
if ! docker image inspect poc-tools >/dev/null 2>&1; then
    echo "ERROR: poc-tools image not built. Build with:" >&2
    echo "  docker build --network host -t poc-tools -f poc/images/tools/Dockerfile poc" >&2
    exit 1
fi

run_tools() {
    docker run --rm --network host \
        -u "$(id -u):$(id -g)" \
        -e HOME=/tmp \
        -e CARGO_HOME=/tmp/cargo-home \
        -e ALL_PROXY="$PROXY" \
        -e HTTP_PROXY="$PROXY" \
        -e HTTPS_PROXY="$PROXY" \
        -e CARGO_HTTP_PROXY="$PROXY" \
        -e CARGO_HTTP_TIMEOUT=30 \
        -e CARGO_NET_RETRY=10 \
        -e CARGO_NET_GIT_FETCH_WITH_CLI=true \
        -v "$SCRIPT_DIR:/work" \
        poc-tools "$@"
}

# 1. Clone akshzyx/EndGame into new empty directory poc/endgame/upstream/ over Tor.
if [ ! -d "$UPSTREAM_DIR/.git" ]; then
    rm -rf "$UPSTREAM_DIR"
    run_tools git -c http.proxy="$PROXY" clone "$ENDGAME_REPO" /work/upstream
fi

if [ -f "$PINNED_FILE" ]; then
    PINNED="$(tr -d '[:space:]' < "$PINNED_FILE")"
    run_tools git -C /work/upstream checkout --detach "$PINNED"
else
    PINNED="$(run_tools git -C /work/upstream rev-parse HEAD)"
    printf '%s\n' "$PINNED" > "$PINNED_FILE"
fi
echo "Pinned EndGame commit: $PINNED"

# 2. Populate poc/endgame/kept/ with the audited keep-list only.
rm -rf "$KEPT_DIR"
mkdir -p "$KEPT_DIR/lua" "$KEPT_DIR/resty" "$KEPT_DIR/sourcecode"

cp "$UPSTREAM_DIR/nginx.conf" "$KEPT_DIR/"
cp "$UPSTREAM_DIR/site.conf" "$KEPT_DIR/"
cp "$UPSTREAM_DIR/lua/cap.lua" "$KEPT_DIR/lua/"

# Copy only text assets from resty/ — explicitly EXCLUDE resty/captcha (untrusted precompiled ELF).
cp "$UPSTREAM_DIR/resty/cap_d.css" "$KEPT_DIR/resty/"
cp "$UPSTREAM_DIR/resty/caphtml.lua" "$KEPT_DIR/resty/"
cp "$UPSTREAM_DIR/resty/queue.html" "$KEPT_DIR/resty/"

cp "$UPSTREAM_DIR/naxsi_core.rules" "$KEPT_DIR/"
cp "$UPSTREAM_DIR/naxsi_whitelist.rules" "$KEPT_DIR/"
cp -R "$UPSTREAM_DIR/sourcecode/captcha-source" "$KEPT_DIR/sourcecode/"

# Read-only reference configs
cp "$UPSTREAM_DIR/torrc" "$KEPT_DIR/"
cp "$UPSTREAM_DIR/endgame.config" "$KEPT_DIR/"
cp "$UPSTREAM_DIR/sysctl.conf" "$KEPT_DIR/"
cp "$UPSTREAM_DIR/limits.conf" "$KEPT_DIR/"

# Sanity check: none of the excluded paths may exist in kept/.
for forbidden in sourcecode/gobalance tor-patch i2pd.conf tunnels.conf torrc2 torrc3 resty/captcha; do
    if [ -e "$KEPT_DIR/$forbidden" ]; then
        echo "ERROR: forbidden path present in kept/: $forbidden" >&2
        exit 1
    fi
done

# 3. Vendor Rust crates for captcha-source over Tor (keeps Cargo.lock in kept/sourcecode/captcha-source/).
LOCK_CACHE="$SCRIPT_DIR/Cargo.lock"
if [ -f "$LOCK_CACHE" ]; then
    cp "$LOCK_CACHE" "$KEPT_DIR/sourcecode/captcha-source/Cargo.lock"
fi
rm -rf "$VENDOR_DIR"
run_tools bash -euo pipefail -c '
    mkdir -p /tmp/cargo-home
    cd /work/kept/sourcecode/captcha-source
    if [ -f Cargo.lock ]; then
        cargo vendor --locked /work/vendor
    else
        cargo vendor /work/vendor
    fi
' > "$SCRIPT_DIR/cargo-config.toml.raw"
cp "$KEPT_DIR/sourcecode/captcha-source/Cargo.lock" "$LOCK_CACHE"

# Extract the [source.*] block from cargo vendor output (rewrite /work/vendor -> /opt/endgame/vendor or relative)
cat > "$SCRIPT_DIR/cargo-config.toml" <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF
rm -f "$SCRIPT_DIR/cargo-config.toml.raw"

# 4. Fetch pinned pure-Lua resty helper libraries over Tor (replacing opaque resty.tgz).
rm -rf "$VENDOR_LUA_DIR"
mkdir -p "$VENDOR_LUA_DIR/resty"
run_tools bash -euo pipefail -c '
    TMP=/tmp/lua-deps
    rm -rf "$TMP" && mkdir -p "$TMP"
    fetch_pin() {
        local name="$1" url="$2" ref="$3" expected_sha="$4"
        git -c http.proxy="'"$PROXY"'" clone --depth 1 --branch "$ref" "$url" "$TMP/$name"
        local actual_sha
        actual_sha="$(git -C "$TMP/$name" rev-parse HEAD)"
        if [ "$actual_sha" != "$expected_sha" ]; then
            echo "ERROR: $name SHA mismatch: got $actual_sha expected $expected_sha" >&2
            exit 1
        fi
    }
    fetch_pin lua-resty-string https://github.com/openresty/lua-resty-string v0.16 7be2e1d907744f965af115819cca9e6580f2e760
    fetch_pin lua-resty-cookie https://github.com/cloudflare/lua-resty-cookie master f418d77082eaef48331302e84330488fdc810ef4
    fetch_pin lua-resty-hmac   https://github.com/jkeys089/lua-resty-hmac v0.06 a87e8e29e14e14896ff1f2fd7857997d72244a63
    fetch_pin lua-resty-random https://github.com/bungle/lua-resty-random master 17b604f7f7dd217557ca548fc1a9a0d373386480

    cp "$TMP/lua-resty-string/lib/resty/aes.lua" \
       "$TMP/lua-resty-string/lib/resty/sha.lua" \
       "$TMP/lua-resty-string/lib/resty/sha256.lua" \
       "$TMP/lua-resty-string/lib/resty/string.lua" \
       "$TMP/lua-resty-cookie/lib/resty/cookie.lua" \
       "$TMP/lua-resty-hmac/lib/resty/hmac.lua" \
       "$TMP/lua-resty-random/lib/resty/random.lua" \
       /work/vendor-lua/resty/
'

echo "Fetch, trim, and vendor complete."
