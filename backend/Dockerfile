# syntax=docker/dockerfile:1
# FastAPI backend + passive scanner. ZAP and Juice Shop run as separate
# services on the private Compose network.

FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend

WORKDIR /app

# libpq is not required for SQLite; no build toolchain is needed because every
# dependency ships a manylinux wheel.
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend/app /app/backend/app
COPY config /app/config
COPY knowledge_base /app/knowledge_base

RUN mkdir -p /app/data /app/reports && \
    useradd --system --uid 10001 --home /app scanner && \
    chown -R scanner:scanner /app/data /app/reports /app/backend

WORKDIR /app/backend
USER scanner

EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=15s --start-period=20s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=12).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
