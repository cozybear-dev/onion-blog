FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

ENV DEBIAN_FRONTEND=noninteractive

# Route all APT traffic through the local egress Tor SOCKS5 proxy.
# Keep Debian's default http://deb.debian.org sources (Release signatures verify integrity).
COPY images/base/apt-tor.conf /etc/apt/apt.conf.d/99-tor-proxy

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        tor \
        python3 \
        python3-stem \
        python3-cryptography \
        python3-yaml \
        python3-pytest \
        gnupg \
        gpgv \
        curl \
        iproute2 \
        procps \
        supervisor \
        netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

COPY lib /opt/pocblog
ENV PYTHONPATH=/opt/pocblog
