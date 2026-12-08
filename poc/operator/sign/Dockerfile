FROM poc-base

RUN useradd -m -d /home/op -s /bin/bash op \
    && mkdir -p /opt/op /home/op/.gnupg \
    && chmod 0700 /home/op/.gnupg

COPY operator/sign/sign.py /opt/op/sign.py

RUN chmod 0755 /opt/op/sign.py

ENV GNUPGHOME=/home/op/.gnupg
WORKDIR /opt/op
