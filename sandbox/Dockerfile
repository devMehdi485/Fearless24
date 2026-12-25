FROM python:3.12-slim
# The base image ships without compiled standard library files. With a read-only file
# system every app start would compile them again, so it is done once, here.
RUN pip install --no-cache-dir --disable-pip-version-check "fastapi>=0.115,<1" "uvicorn>=0.34,<1" "httpx>=0.28,<1" \
 && (python -m compileall -q /usr/local/lib/python3.12 || true) \
 && useradd --uid 10001 --no-create-home judge
COPY runner.py visitor.py /opt/
USER 10001
ENV TMPDIR=/work HOME=/work PYTHONDONTWRITEBYTECODE=1
WORKDIR /work
CMD ["python", "/opt/runner.py"]
