# A Debian server with systemd, prepared as docs/deployment.md says, for tests/test_systemd.py:
#   docker build -t fearless24-systemd:test -f tests/linux/Dockerfile .
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv python3 python3-venv curl && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN useradd --system --create-home --home-dir /opt/fearless24 fearless24 && mkdir /opt/fearless24/app && chown fearless24 /opt/fearless24/app
USER fearless24
WORKDIR /opt/fearless24/app
COPY --chown=fearless24 requirements.txt .
RUN python3 -m venv .venv && .venv/bin/pip install --no-cache-dir -r requirements.txt
USER root
STOPSIGNAL SIGRTMIN+3
CMD ["sh", "-c", "mount -o remount,rw /sys/fs/cgroup; exec /sbin/init"]
