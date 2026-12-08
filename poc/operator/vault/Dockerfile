FROM poc-base

RUN apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 update \
    && apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 install -y --no-install-recommends \
        onionbalance \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -d /home/op -s /bin/bash op \
    && mkdir -p /opt/op /home/op/.gnupg \
    && chmod 0700 /home/op/.gnupg

COPY operator/vault/vault.py /opt/op/vault.py

RUN chmod 0755 /opt/op/vault.py

ENV GNUPGHOME=/home/op/.gnupg
WORKDIR /opt/op
