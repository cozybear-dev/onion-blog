FROM poc-base

# cargo-audit is not packaged in Debian 13 (trixie); RustSec advisory checks
# run against a Tor-cloned rustsec/advisory-db using Python 3.13 stdlib (tomllib).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git \
        cargo \
        rustc \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
