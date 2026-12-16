#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PYTHON="$ROOT/.venv/bin/python"

NETWORK_MANAGER="$ROOT/scripts/network_manager.py"

SENSOR_MANAGER="$ROOT/scripts/sensor_manager.sh"

cd "$ROOT"

network() {
    sudo "$PYTHON" "$NETWORK_MANAGER" "$1"
}

sensors() {
    "$SENSOR_MANAGER" "$1"
}

start_lab() {
    echo "============================================"
    echo " EDGE AI SECURE IoT GATEWAY - STARTUP"
    echo "============================================"

    network start

    "$ROOT/scripts/start_devices.sh"

    sensors start

    echo "============================================"
    echo "[SUCCESS] Complete laboratory operational"
    echo "============================================"
}

stop_lab() {
    echo "============================================"
    echo " EDGE AI SECURE IoT GATEWAY - SHUTDOWN"
    echo "============================================"

    sensors stop

    if pgrep -x zeek >/dev/null ||
       pgrep -x suricata >/dev/null; then

        echo "[ERROR] Unmanaged sensor processes remain."
        echo "Network teardown refused."
        return 1
    fi

    "$ROOT/scripts/stop_devices.sh"

    network stop

    echo "[SUCCESS] Complete laboratory stopped"
}

status_lab() {
    local failed=0

    echo "============================================"
    echo " EDGE AI SECURE IoT GATEWAY - SYSTEM HEALTH"
    echo "============================================"

    network status || failed=1

    "$ROOT/scripts/status_devices.sh" || failed=1

    sensors status || failed=1

    echo "============================================"

    if [[ "$failed" -eq 0 ]]; then
        echo "[HEALTHY] All laboratory components running"
    else
        echo "[DEGRADED] One or more components unavailable"
    fi

    return "$failed"
}

case "${1:-}" in
    start)
        start_lab
        ;;
    stop)
        stop_lab
        ;;
    status)
        status_lab
        ;;
    restart)
        stop_lab
        start_lab
        ;;
    *)
        echo "Usage: $0 {start|stop|status|restart}"
        exit 1
        ;;
esac
