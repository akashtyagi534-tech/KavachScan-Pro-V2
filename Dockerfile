# KavachScan Pro V2 - Render-ready production image
# Python 3.11-slim, non-root, $PORT-bound uvicorn with SSE-friendly settings.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# curl: container healthcheck. tor: optional onion-routing parity; the app
# falls back to direct hardened mode automatically when tor is unavailable.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl tor ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend /app/backend

RUN useradd --create-home --uid 10001 kavach \
    && chown -R kavach:kavach /app
USER kavach

WORKDIR /app/backend
EXPOSE 10000

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT:-10000}/api/health" || exit 1

# One worker: SSE streams and the in-memory war-room registry must share state.
# --timeout-keep-alive 75 keeps Render's proxy from racing the heartbeat.
CMD ["sh", "-c", "if command -v tor >/dev/null 2>&1; then mkdir -p /tmp/tor/data && chmod 700 /tmp/tor && tor -f /app/backend/torrc >/tmp/tor/boot.log 2>&1 & fi; exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-10000} --workers 1 --timeout-keep-alive 75"]
