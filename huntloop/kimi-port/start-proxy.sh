#!/usr/bin/env bash
set -euo pipefail

FLOW_DIR="${1:-/home/ashiz/claude/BB-Skills/huntloop/traffic}"
TARGET="${2:-huntloop}"
LISTEN_PORT=8788
UPSTREAM="http://127.0.0.1:8080"

mkdir -p "$FLOW_DIR"
FLOW_FILE="$FLOW_DIR/${TARGET}-$(date +%Y%m%d-%H%M%S).flow"

# Check Burp is reachable
if timeout 2 bash -c "echo >/dev/tcp/127.0.0.1/8080" 2>/dev/null; then
    echo "[+] Burp proxy at :8080 — chaining upstream"
    MODE="--mode upstream:${UPSTREAM}"
else
    echo "[!] Burp not reachable at :8080 — running standalone (no upstream)"
    MODE=""
fi

# Kill existing mitmdump on this port
pkill -f "mitmdump.*--listen-port ${LISTEN_PORT}" 2>/dev/null && sleep 1 || true

echo "[+] Starting mitmdump on :${LISTEN_PORT} → $FLOW_FILE"
exec mitmdump \
    --listen-port "$LISTEN_PORT" \
    --set block_global=false \
    $MODE \
    -w "$FLOW_FILE"
