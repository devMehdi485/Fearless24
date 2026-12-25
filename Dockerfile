# Fearless24 in front of a real site. The demo shop is not meant to run in here: it needs Docker itself for its sandbox.
FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt \
 && useradd --uid 10001 --no-create-home fearless \
 && mkdir /data /caddy && chown fearless /data /caddy
COPY run.py .
COPY fearless fearless
COPY dashboard dashboard
COPY sandbox sandbox
COPY simulator simulator
COPY target_app target_app
ENV FEARLESS_DATA=/data FEARLESS_EXPORTS=/data/exports GATEWAY_HOST=0.0.0.0 CONSOLE_HOST=0.0.0.0 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER fearless
VOLUME /data
EXPOSE 8080 9000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/healthz', timeout=4)"]
CMD ["python", "run.py"]
