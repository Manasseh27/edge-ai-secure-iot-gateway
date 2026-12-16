#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

ZEEK_UNIT="edge-gateway-zeek.service"
SURICATA_UNIT="edge-gateway-suricata.service"

ZEEK="/opt/zeek/bin/zeek"
SURICATA="/usr/bin/suricata"

ZEEK_POLICY="$ROOT/config/zeek/gateway.zeek"
SURICATA_CONFIG="$ROOT/config/suricata/suricata.yaml"

ZEEK_LOG="$ROOT/logs/zeek"
SURICATA_LOG="$ROOT/logs/suricata"

PYTHON="$ROOT/.venv/bin/python"

is_active() {
    systemctl is-active --quiet "$1"
}

wait_for_service() {
    local unit="$1"

    for attempt in {1..15}; do
        if is_active "$unit"; then
            sleep 2

            if is_active "$unit"; then
                echo "[PASS] $unit running"
                return 0
            fi
        fi

        sleep 1
    done

    echo "[ERROR] $unit failed to remain active"

    sudo journalctl \
        -u "$unit" \
        -n 20 \
        --no-pager

    return 1
}

preflight() {
    if ! ip link show mirror0 >/dev/null 2>&1; then
        echo "[ERROR] Monitoring interface missing"
        return 1
    fi

    if [[ ! -x "$ZEEK" || ! -x "$SURICATA" ]]; then
        echo "[ERROR] Sensor executable missing"
        return 1
    fi

    if [[ ! -f "$ZEEK_POLICY" ]]; then
        echo "[ERROR] Zeek policy missing"
        return 1
    fi

    if ! is_active "$ZEEK_UNIT" &&
       pgrep -x zeek >/dev/null; then
        echo "[ERROR] Unmanaged Zeek process detected"
        return 1
    fi

    if ! is_active "$SURICATA_UNIT" &&
       pgrep -x suricata >/dev/null; then
        echo "[ERROR] Unmanaged Suricata process detected"
        return 1
    fi

    mkdir -p "$ZEEK_LOG" "$SURICATA_LOG"

    if [[ ! -f "$SURICATA_CONFIG" ]]; then
        "$PYTHON" "$ROOT/gateway/capture/configure_suricata.py"
    fi
}

start_zeek() {
    if is_active "$ZEEK_UNIT"; then
        echo "[SKIP] Zeek already running"
        return 0
    fi

    sudo systemd-run \
        --unit="$ZEEK_UNIT" \
        --collect \
        --property=Type=exec \
        --property="WorkingDirectory=$ZEEK_LOG" \
        --property=KillSignal=SIGINT \
        --property=TimeoutStopSec=30 \
        --property=NoNewPrivileges=yes \
        --property=UMask=0027 \
        "$ZEEK" \
        -i mirror0 \
        -C \
        "$ZEEK_POLICY"

    wait_for_service "$ZEEK_UNIT"
}

start_suricata() {
    if is_active "$SURICATA_UNIT"; then
        echo "[SKIP] Suricata already running"
        return 0
    fi

    sudo systemd-run \
        --unit="$SURICATA_UNIT" \
        --collect \
        --property=Type=exec \
        --property="WorkingDirectory=$SURICATA_LOG" \
        --property=KillSignal=SIGINT \
        --property=TimeoutStopSec=30 \
        --property=NoNewPrivileges=yes \
        --property=UMask=0027 \
        "$SURICATA" \
        -c "$SURICATA_CONFIG" \
        --af-packet=mirror0 \
        -l "$SURICATA_LOG"

    wait_for_service "$SURICATA_UNIT"
}

stop_service() {
    local unit="$1"

    if is_active "$unit"; then
        sudo systemctl stop "$unit"
        echo "[STOPPED] $unit"
    else
        echo "[SKIP] $unit not active"
    fi
}

start_sensors() {
    preflight

    local zeek_existing=0
    local suricata_existing=0

    if is_active "$ZEEK_UNIT"; then
        zeek_existing=1
    fi

    if is_active "$SURICATA_UNIT"; then
        suricata_existing=1
    fi

    if start_zeek && start_suricata; then
        echo "[SUCCESS] Both monitoring sensors running"
    else
        echo "[ROLLBACK] Sensor startup failed"

        if [[ "$suricata_existing" -eq 0 ]]; then
            stop_service "$SURICATA_UNIT"
        fi

        if [[ "$zeek_existing" -eq 0 ]]; then
            stop_service "$ZEEK_UNIT"
        fi

        return 1
    fi
}

stop_sensors() {
    local failed=0

    stop_service "$SURICATA_UNIT" || failed=1
    stop_service "$ZEEK_UNIT" || failed=1

    return "$failed"
}

status_sensors() {
    local failed=0

    echo "===== MONITORING SENSORS ====="

    for unit in "$ZEEK_UNIT" "$SURICATA_UNIT"; do
        if is_active "$unit"; then
            echo "[RUNNING] $unit"

            systemctl show "$unit" \
                --property=MainPID \
                --property=MemoryCurrent \
                --property=ActiveState \
                --property=SubState
        else
            echo "[STOPPED] $unit"
            failed=1
        fi
    done

    return "$failed"
}

case "${1:-}" in
    start)
        start_sensors
        ;;
    stop)
        stop_sensors
        ;;
    status)
        status_sensors
        ;;
    restart)
        stop_sensors
        start_sensors
        ;;
    *)
        echo "Usage: $0 {start|stop|status|restart}"
        exit 1
        ;;
esac
