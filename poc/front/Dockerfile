FROM poc-tools AS captcha-builder

WORKDIR /build/captcha-source
COPY endgame/kept/sourcecode/captcha-source/ /build/captcha-source/
COPY endgame/vendor/ /build/captcha-source/vendor/
COPY endgame/cargo-config.toml /build/captcha-source/.cargo/config.toml

RUN cargo build --offline --frozen --release

FROM poc-base AS front-core

RUN apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 update \
    && apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 install -y --no-install-recommends \
        nginx \
        openssh-server \
        sudo \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/ssh/ssh_host_* \
    && rm -f /etc/nginx/sites-enabled/default \
    && rm -rf /var/log/nginx/* \
    && usermod -p '*' root \
    && useradd --system --home-dir /nonexistent --shell /bin/sh ops \
    && usermod -p '*' ops \
    && useradd --system --home-dir /srv/inbox-chroot --shell /usr/sbin/nologin inbox \
    && usermod -p '*' inbox \
    && printf '#!/bin/sh\nexec sudo -n /usr/local/sbin/onion-ops-helper\n' > /usr/local/sbin/onion-ops-cmd \
    && chmod 0755 /usr/local/sbin/onion-ops-cmd \
    && printf 'Defaults! /usr/local/sbin/onion-ops-helper env_keep += "SSH_ORIGINAL_COMMAND"\nops ALL=(root) NOPASSWD: /usr/local/sbin/onion-ops-helper\n' > /etc/sudoers.d/onion-ops \
    && chmod 0440 /etc/sudoers.d/onion-ops \
    && mkdir -p /run/sshd /etc/poc/front /opt/front /opt/vanguards /srv/inbox-chroot/upload \
    && chmod 0755 /run/sshd /srv/inbox-chroot \
    && chown root:root /srv/inbox-chroot \
    && chown inbox:inbox /srv/inbox-chroot/upload \
    && chmod 0755 /srv/inbox-chroot/upload

# Copy only the Python package from the pinned upstream vanguards checkout (no pip, no clearnet)
# and apply the narrow Tor 0.4.9 HSSR_JOINED 1-cell patch (N11).
COPY front/vanguards/upstream/src/vanguards /opt/vanguards/vanguards
COPY front/patch_bandguards.py /tmp/patch_bandguards.py
RUN python3 /tmp/patch_bandguards.py /opt/vanguards/vanguards/bandguards.py \
    && rm -f /tmp/patch_bandguards.py \
    && printf '#!/usr/bin/env python3\nimport sys\nsys.path.insert(0, "/opt/vanguards")\nfrom vanguards.main import main\nif __name__ == "__main__":\n    main()\n' > /usr/local/bin/vanguards \
    && chmod 0755 /usr/local/bin/vanguards

COPY front/torrc-public.tmpl /etc/poc/front/torrc-public.tmpl
COPY front/torrc-admin.tmpl /etc/poc/front/torrc-admin.tmpl
COPY front/sshd_config /etc/poc/front/sshd_config
COPY front/supervisord.conf /etc/poc/front/supervisord.conf
COPY front/vanguards.conf /etc/poc/front/vanguards.conf
COPY front/entrypoint.py /opt/front/entrypoint.py
COPY front/activate.py /opt/front/activate.py
COPY front/health.py /opt/front/health.py
COPY front/selfcheck.py /opt/front/selfcheck.py
COPY front/ops_helper.py /usr/local/sbin/onion-ops-helper

RUN chmod 0755 /opt/front/entrypoint.py /opt/front/activate.py /opt/front/health.py /opt/front/selfcheck.py /usr/local/sbin/onion-ops-helper \
    && ln -sf /run/onion/supervisord.conf /etc/supervisor/supervisord.conf \
    && ln -sf /etc/poc/front/sshd_config /etc/ssh/sshd_config

CMD ["python3", "/opt/front/entrypoint.py"]

FROM front-core AS front-test

COPY front/nginx/nodefense.conf /etc/nginx/nginx.conf
RUN touch /etc/poc/TEST_IMAGE

FROM front-core AS front

RUN apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 update \
    && apt-get -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 install -y --no-install-recommends \
        libnginx-mod-http-ndk \
        libnginx-mod-http-lua \
        libnginx-mod-http-headers-more-filter \
        lua-resty-core \
        lua-resty-lrucache \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/nginx/sites-enabled/default \
    && rm -rf /var/log/nginx/* \
    && mkdir -p /etc/nginx/lua /etc/nginx/resty/resty /etc/nginx/sites-enabled

COPY --from=captcha-builder /build/captcha-source/target/release/captcha /usr/local/bin/endgame-captcha
COPY endgame/vendor-lua/resty/ /etc/nginx/resty/resty/
COPY front/nginx/endgame/nginx.conf /etc/nginx/nginx.conf
COPY front/nginx/endgame/site.conf /etc/nginx/sites-enabled/site.conf
COPY front/nginx/endgame/lua/cap.lua /etc/nginx/lua/cap.lua
COPY front/nginx/endgame/resty/ /etc/nginx/resty/
COPY front/endgame_helper.py /opt/front/endgame_helper.py
COPY front/tor_close_proxy.py /opt/front/tor_close_proxy.py

RUN chmod 0755 /usr/local/bin/endgame-captcha /opt/front/endgame_helper.py /opt/front/tor_close_proxy.py \
    && rm -f /etc/poc/TEST_IMAGE
