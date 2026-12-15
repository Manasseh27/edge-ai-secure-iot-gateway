#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

ZEEK="/opt/zeek/bin/zeek"
INTERFACE="mirror0"
POLICY="$ROOT/config/zeek/gateway.zeek"
LOG_DIR="$ROOT/logs/zeek"

mkdir -p "$LOG_DIR"

cd "$LOG_DIR"

echo "[ZEEK] Interface: $INTERFACE"
echo "[ZEEK] Policy: $POLICY"
echo "[ZEEK] Logs: $LOG_DIR"

exec sudo "$ZEEK" \
    -i "$INTERFACE" \
    -C \
    "$POLICY"
