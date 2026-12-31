# PROJECT ADHIKSHA — Hardened isolated web reverse-engineering MCP server (mcp-web-re)
# Build from repo root: docker build -f mcp_servers/mcp_web_re/Dockerfile -t adhiksha-mcp-web-re .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend:/app \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    HOME=/tmp

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY backend/adhiksha /app/backend/adhiksha
COPY mcp_servers/__init__.py /app/mcp_servers/__init__.py
COPY mcp_servers/common /app/mcp_servers/common
COPY mcp_servers/mcp_web_re /app/mcp_servers/mcp_web_re

RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then \
        export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; \
    fi \
    && pip install --no-cache-dir ".[mcp,security,web-sandbox]" \
    && mkdir -p /ms-playwright \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright

ENV HTTP_PROXY=http://egress-proxy:3128 \
    HTTPS_PROXY=http://egress-proxy:3128 \
    NO_PROXY=egress-proxy \
    WEB_SANDBOX_ENABLED=true

USER 65534:65534

EXPOSE 8102

CMD ["python", "-m", "mcp_servers.mcp_web_re.server", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8102"]
