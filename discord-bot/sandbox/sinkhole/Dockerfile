# AntiRat sandbox sinkhole: fake DNS/HTTP/HTTPS that only logs. Never forwards anything.
FROM python:3.13-slim
RUN pip install --no-cache-dir "cryptography>=43" && useradd -u 10002 -M -s /usr/sbin/nologin sink
COPY sinkhole.py /opt/sinkhole.py
USER 10002
ENTRYPOINT ["python3", "-u", "/opt/sinkhole.py"]
