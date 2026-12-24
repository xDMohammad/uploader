#!/usr/bin/env bash
set -e

PORT="${PORT:-8443}"

echo "[1/2] Issuing / verifying free Let's Encrypt IP SSL certificate..."
python3 acme_ssl.py

echo "[2/2] Starting Watch Party over HTTPS on port $PORT..."
exec gunicorn --certfile=certs/fullchain.pem --keyfile=certs/privkey.pem \
  -w 1 -k gthread --threads 100 --timeout 0 \
  -b "0.0.0.0:$PORT" app:app
