FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

ENV DEBIAN_FRONTEND=noninteractive

# Step 1: only generic ca-certificates over default HTTP
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && sed -i 's|http://deb\.debian\.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && PT_PKG="$(apt-cache policy lyrebird | grep -q 'Candidate: [0-9]' && echo lyrebird || echo obfs4proxy)" \
    && echo "Selected pluggable transport package: $PT_PKG" \
    && apt-get install -y --no-install-recommends tor "$PT_PKG" iproute2 \
    && if [ ! -x /usr/bin/lyrebird ] && [ -x /usr/bin/obfs4proxy ]; then ln -s /usr/bin/obfs4proxy /usr/bin/lyrebird; fi \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/tor && chown debian-tor:debian-tor /var/lib/tor && chmod 700 /var/lib/tor

COPY torrc /etc/tor/torrc

CMD ["tor", "-f", "/etc/tor/torrc"]
