# PROJECT ADHIKSHA — Backend runtime image (Phase 2)
# Includes real tesseract-ocr + English traineddata for screenshot intake OCR.
# WeasyPrint system libs (libpango/libcairo) can be added in Phase 4 if needed.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend:/app \
    STORAGE_ROOT=/app/storage

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        tesseract-ocr \
        tesseract-ocr-eng \
        libgomp1 \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 adhiksha \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin adhiksha

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY backend /app/backend
COPY mcp_servers /app/mcp_servers
COPY demo_fixtures /app/demo_fixtures

RUN pip install --no-cache-dir ".[mcp,security,ocr]" \
    && mkdir -p /app/storage/vault \
    && chown -R 10001:10001 /app/storage

USER 10001:10001

EXPOSE 8000

# Entrypoint module adhiksha.main:app is introduced in Phase 4.
CMD ["python", "-m", "uvicorn", "adhiksha.main:app", "--host", "0.0.0.0", "--port", "8000"]
