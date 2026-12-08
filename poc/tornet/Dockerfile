FROM poc-base

COPY tornet/init.py \
     tornet/entrypoint.py \
     tornet/torrc-authority.tmpl \
     tornet/torrc-relay.tmpl \
     tornet/torrc-client-common \
     /opt/tornet/

RUN chmod 0755 /opt/tornet/init.py /opt/tornet/entrypoint.py

CMD ["python3", "/opt/tornet/entrypoint.py"]
