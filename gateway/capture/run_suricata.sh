#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

CONFIG="$ROOT/config/suricata/suricata.yaml"
LOG_DIR="$ROOT/logs/suricata"

mkdir -p "$LOG_DIR"

echo "[SURICATA] Interface: mirror0"
echo "[SURICATA] Configuration: $CONFIG"
echo "[SURICATA] Logs: $LOG_DIR"

exec sudo /usr/bin/suricata \
    -c "$CONFIG" \
    --af-packet=mirror0 \
    -l "$LOG_DIR"
