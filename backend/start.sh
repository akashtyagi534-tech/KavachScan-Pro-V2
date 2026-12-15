#!/bin/sh
# KavachScan-Pro v6.0.0 - Tor starts in the background, never blocks health.
mkdir -p /tmp/tor/data 2>/dev/null || true
chmod 700 /tmp/tor 2>/dev/null || true

if command -v tor >/dev/null 2>&1; then
  tor -f /app/torrc >/tmp/tor/boot.log 2>&1 &
  echo "[kavach] embedded Tor bootstrap started on 127.0.0.1:9050 (control 9051)"
else
  echo "[kavach] tor binary unavailable; direct hardened fallback active"
fi

exec uvicorn main:app --host 0.0.0.0 --port "${PORT:-8000}"
