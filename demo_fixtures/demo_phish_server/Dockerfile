FROM python:3.12-slim

RUN useradd --system --uid 65534 --create-home sandbox \
    && pip install --no-cache-dir fastapi>=0.115.0 uvicorn>=0.32.0

WORKDIR /app
COPY app.py /app/app.py
COPY static /app/static

USER 65534:65534
EXPOSE 8090
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8090"]
