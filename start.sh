#!/usr/bin/env sh
set -eu

# The server reads HOST, PORT, HTTPS_PORT, and TLS settings from .env. Optional
# arguments override the port pair for this run:
#   ./start.sh            -> use .env / defaults (HTTP 80, HTTPS 443)
#   ./start.sh 8080 8443  -> HTTP 8080, HTTPS 8443
if [ "$#" -ge 1 ]; then export PORT="$1"; fi
if [ "$#" -ge 2 ]; then export HTTPS_PORT="$2"; fi

cd "$(dirname "$0")"
echo "Starting Harborline (HTTP ${PORT:-from .env / 80}, HTTPS ${HTTPS_PORT:-from .env / 443})..."
if [ -n "${PORT:-}" ] && [ "$PORT" -lt 1024 ]; then
  echo "Ports below 1024 need root or CAP_NET_BIND_SERVICE (for example: sudo ./start.sh)."
elif [ -n "${HTTPS_PORT:-}" ] && [ "$HTTPS_PORT" -lt 1024 ]; then
  echo "Ports below 1024 need root or CAP_NET_BIND_SERVICE (for example: sudo ./start.sh)."
fi
exec node server.js
