#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

UNIT="edge-gateway-features.service"

ACTION="${1:-status}"

start_service() {

    if systemctl is-active --quiet "$UNIT"; then

        echo "[INFO] Feature service already active"
        return 0
    fi

    for dependency in \
        edge-gateway-zeek.service \
        edge-gateway-ingestion.service \
        edge-gateway-accounting.service
    do

        if ! systemctl is-active --quiet "$dependency"; then

            echo "[ERROR] Dependency inactive: $dependency"
            return 1
        fi

    done

    sudo systemd-run \
        --unit="$UNIT" \
        --collect \
        --property=Type=exec \
        --property="WorkingDirectory=$ROOT" \
        --property=Restart=on-failure \
        --property=RestartSec=3 \
        --property=StartLimitIntervalSec=60 \
        --property=StartLimitBurst=5 \
        --property=TimeoutStopSec=30 \
        --property=KillSignal=SIGTERM \
        --property=NoNewPrivileges=yes \
        --property=UMask=0027 \
        --setenv=PYTHONUNBUFFERED=1 \
        "$ROOT/.venv/bin/python" \
        -m gateway.features.feature_worker

    sleep 3

    if ! systemctl is-active --quiet "$UNIT"; then

        sudo journalctl \
            -u "$UNIT" -n 30 --no-pager

        return 1
    fi

    echo "[PASS] Feature service active"
}

case "$ACTION" in

    start)
        start_service
        ;;

    stop)
        sudo systemctl stop "$UNIT"
        ;;

    restart)
        sudo systemctl stop "$UNIT"
        start_service
        ;;

    status)
        systemctl show "$UNIT" \
            -p ActiveState \
            -p SubState \
            -p MainPID \
            -p MemoryCurrent \
            -p NRestarts
        ;;

    logs)
        sudo journalctl \
            -u "$UNIT" -n 30 --no-pager
        ;;

    *)
        echo "Usage: $0 {start|stop|restart|status|logs}"
        exit 1
        ;;

esac
