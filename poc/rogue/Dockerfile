FROM poc-front-test

RUN apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 update \
    && apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 install -y --no-install-recommends \
        onionbalance \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/rogue /srv/forged \
    && chmod 0755 /opt/rogue /srv/forged

COPY rogue/entrypoint.py /opt/rogue/entrypoint.py
RUN chmod 0755 /opt/rogue/entrypoint.py

CMD ["python3", "/opt/rogue/entrypoint.py"]
