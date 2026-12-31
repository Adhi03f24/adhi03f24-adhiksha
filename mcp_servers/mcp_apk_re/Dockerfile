# PROJECT ADHIKSHA — Hardened static APK reverse-engineering MCP server (mcp_apk_re)
# Build from repo root: docker build -f mcp_servers/mcp_apk_re/Dockerfile .
FROM python:3.12-slim

ARG JADX_VERSION=1.5.7
ARG JADX_SHA256=1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    XDG_CONFIG_HOME=/tmp/.config \
    PYTHONPATH=/app/backend:/app \
    PATH="/opt/jadx/bin:${PATH}"

RUN --mount=type=secret,id=extra_ca,required=false \
    apt-get update \
    && apt-get install -y --no-install-recommends \
        default-jre-headless \
        curl \
        unzip \
        ca-certificates \
    && if [ -f /run/secrets/extra_ca ]; then \
        cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-build-ca.crt \
        && update-ca-certificates; \
       fi \
    && curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
        -o /tmp/jadx.zip \
    && echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c - \
    && mkdir -p /opt/jadx \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && chmod -R a+rX /opt/jadx \
    && chmod 0755 /opt/jadx/bin/jadx \
    && rm -f /tmp/jadx.zip \
    && if [ -f /usr/local/share/ca-certificates/extra-build-ca.crt ]; then \
        rm -f /usr/local/share/ca-certificates/extra-build-ca.crt \
        && update-ca-certificates --fresh; \
       fi \
    && apt-get purge -y --auto-remove curl unzip \
    && rm -rf /var/lib/apt/lists/* \
    && jadx --version

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY backend/adhiksha /app/backend/adhiksha
COPY mcp_servers/__init__.py /app/mcp_servers/__init__.py
COPY mcp_servers/common /app/mcp_servers/common
COPY mcp_servers/mcp_apk_re /app/mcp_servers/mcp_apk_re

RUN pip install --no-cache-dir ".[mcp,security]"

USER 65534:65534

EXPOSE 8101

CMD ["python", "-m", "mcp_servers.mcp_apk_re.server", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8101"]
