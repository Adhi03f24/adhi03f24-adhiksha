FROM python:3.12-slim

RUN pip install --no-cache-dir "fastapi>=0.115.0" "uvicorn>=0.32.0"

WORKDIR /app
COPY app.py /app/app.py
COPY static /app/static

USER 65534:65534
EXPOSE 8090
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8090"]
