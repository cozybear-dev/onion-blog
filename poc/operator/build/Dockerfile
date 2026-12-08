FROM poc-base

RUN apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 update \
    && apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 install -y --no-install-recommends \
        hugo \
        mat2 \
        libimage-exiftool-perl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/op /work

COPY operator/build/publish.py /opt/op/publish.py
COPY operator/build/site /opt/op/site
COPY operator/build/tests /opt/op/tests

RUN chmod 0755 /opt/op/publish.py

WORKDIR /opt/op
