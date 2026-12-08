FROM poc-base

RUN mkdir -p /run/reader /etc/poc/reader /opt/reader /home/reader \
    && chmod 0755 /opt/reader /home/reader

COPY reader/torrc /etc/poc/reader/torrc
COPY reader/entrypoint.py /opt/reader/entrypoint.py
COPY reader/measure.py /opt/reader/measure.py
COPY reader/tests /opt/reader/tests
COPY endgame/markers.txt /opt/markers.txt

RUN chmod 0755 /opt/reader/entrypoint.py /opt/reader/measure.py

ENV PYTHONPATH=/opt/pocblog:/opt/reader

CMD ["python3", "/opt/reader/entrypoint.py"]
