# PROJECT ADHIKSHA — mcp-osint-free FastMCP server (port 8103)
# Build from repository root:
#   docker build -f mcp_servers/mcp_osint_free/Dockerfile -t adhiksha-mcp-osint-free .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend:/app \
    STORAGE_ROOT=/app/storage

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY backend/adhiksha /app/backend/adhiksha
COPY mcp_servers/__init__.py /app/mcp_servers/__init__.py
COPY mcp_servers/common /app/mcp_servers/common
COPY mcp_servers/mcp_osint_free /app/mcp_servers/mcp_osint_free
COPY demo_fixtures/mock_intel /app/demo_fixtures/mock_intel

RUN pip install --no-cache-dir ".[mcp,security]" \
    && mkdir -p /app/storage/vault \
    && chown -R 65534:65534 /app/storage

USER 65534:65534

EXPOSE 8103

CMD ["python", "-m", "mcp_servers.mcp_osint_free.server", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8103"]
