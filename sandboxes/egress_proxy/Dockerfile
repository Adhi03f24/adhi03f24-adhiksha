# PROJECT ADHIKSHA — Hardened SSRF-enforcing egress proxy
# Build from repo root: docker build -f sandboxes/egress_proxy/Dockerfile -t adhiksha-egress-proxy .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend:/app \
    EXECUTION_MODE=live \
    EGRESS_LOG_PATH=/var/log/egress/egress.jsonl \
    PROXY_HOST=0.0.0.0 \
    PROXY_PORT=3128

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY backend/adhiksha /app/backend/adhiksha
COPY sandboxes/__init__.py /app/sandboxes/__init__.py
COPY sandboxes/egress_proxy /app/sandboxes/egress_proxy

RUN pip install --no-cache-dir . \
    && mkdir -p /var/log/egress \
    && chown -R 65534:65534 /var/log/egress

USER 65534:65534

EXPOSE 3128

CMD ["python", "-m", "sandboxes.egress_proxy.proxy"]
