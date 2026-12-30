# PROJECT ADHIKSHA — mcp-govt-adapters FastMCP server image (Phase 2)
# Build from repository root:
#   docker build -f mcp_servers/mcp_govt_adapters/Dockerfile -t adhiksha/mcp-govt-adapters .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend:/app

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY backend/adhiksha /app/backend/adhiksha
COPY mcp_servers/__init__.py /app/mcp_servers/__init__.py
COPY mcp_servers/common /app/mcp_servers/common
COPY mcp_servers/mcp_govt_adapters /app/mcp_servers/mcp_govt_adapters
COPY demo_fixtures/mock_intel /app/demo_fixtures/mock_intel

RUN pip install --no-cache-dir ".[mcp,security]"

USER 65534:65534

EXPOSE 8104

CMD ["python", "-m", "mcp_servers.mcp_govt_adapters.server", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8104"]
