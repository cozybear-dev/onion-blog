FROM poc-base

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        onionbalance \
        openssh-server \
        sudo \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/ssh/ssh_host_* \
    && usermod -p '*' root \
    && useradd --system --home-dir /nonexistent --shell /bin/sh ops \
    && usermod -p '*' ops \
    && printf '#!/bin/sh\nexec sudo -n /usr/local/sbin/onion-ops-helper\n' > /usr/local/sbin/onion-ops-cmd \
    && chmod 0755 /usr/local/sbin/onion-ops-cmd \
    && printf 'Defaults! /usr/local/sbin/onion-ops-helper env_keep += "SSH_ORIGINAL_COMMAND"\nops ALL=(root) NOPASSWD: /usr/local/sbin/onion-ops-helper\n' > /etc/sudoers.d/onion-ops \
    && chmod 0440 /etc/sudoers.d/onion-ops \
    && mkdir -p /run/sshd /etc/poc/balancer /opt/balancer \
    && chmod 0755 /run/sshd

COPY balancer/torrc.tmpl /etc/poc/balancer/torrc.tmpl
COPY balancer/sshd_config /etc/poc/balancer/sshd_config
COPY balancer/supervisord.conf /etc/poc/balancer/supervisord.conf
COPY balancer/entrypoint.py /opt/balancer/entrypoint.py
COPY balancer/guard.py /opt/balancer/guard.py
COPY balancer/ops_helper.py /usr/local/sbin/onion-ops-helper

RUN chmod 0755 /opt/balancer/entrypoint.py /opt/balancer/guard.py /usr/local/sbin/onion-ops-helper \
    && ln -sf /etc/poc/balancer/supervisord.conf /etc/supervisor/supervisord.conf

CMD ["python3", "/opt/balancer/entrypoint.py"]
