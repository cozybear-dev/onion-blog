FROM poc-base

RUN apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 update \
    && apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 install -y --no-install-recommends \
        openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -d /home/op -s /bin/bash op \
    && mkdir -p /home/op/ssh /home/op/auth /home/op/state /run/op-admin /etc/poc/op-admin /opt/op /etc/ssh/ssh_config.d \
    && chmod 0700 /home/op/ssh /home/op/auth \
    && printf 'Include /home/op/ssh/config\n' > /etc/ssh/ssh_config.d/00-op-admin.conf

COPY operator/admin/torrc /etc/poc/op-admin/torrc
COPY operator/admin/ssh_config.tmpl /etc/poc/op-admin/ssh_config.tmpl
COPY operator/admin/supervisord.conf /etc/poc/op-admin/supervisord.conf
COPY operator/admin/entrypoint.py /opt/op/entrypoint.py

RUN chmod 0755 /opt/op/entrypoint.py \
    && ln -sf /etc/poc/op-admin/supervisord.conf /etc/supervisor/supervisord.conf

WORKDIR /home/op

CMD ["python3", "/opt/op/entrypoint.py"]
