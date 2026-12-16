#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

UNIT="edge-gateway-inference.service"

PYTHON="$ROOT/.venv/bin/python"

ACTION="${1:-status}"

if [[ "$EUID" -ne 0 ]]; then
    exec sudo bash "$0" "$@"
fi

start_service() {

    if systemctl is-active --quiet "$UNIT"; then
        echo "[INFO] Inference service already running"
        return 0
    fi

    for dependency in \
        edge-gateway-zeek.service \
        edge-gateway-suricata.service \
        edge-gateway-ingestion.service \
        edge-gateway-accounting.service \
        edge-gateway-features.service
    do

        if ! systemctl is-active --quiet "$dependency"; then

            echo "[ERROR] Required service inactive: $dependency"

            return 1

        fi

    done

    systemd-run \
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
        --setenv=OMP_NUM_THREADS=2 \
        --setenv=MKL_NUM_THREADS=2 \
        "$PYTHON" -m intelligence.inference.worker

    sleep 3

    if ! systemctl is-active --quiet "$UNIT"; then

        journalctl -u "$UNIT" -n 30 --no-pager

        return 1

    fi

    echo "[PASS] AI inference service started"

}

stop_service() {

    if systemctl is-active --quiet "$UNIT"; then

        systemctl stop "$UNIT"

    fi

    echo "[PASS] AI inference service stopped"

}

case "$ACTION" in

    start)
        start_service
        ;;

    stop)
        stop_service
        ;;

    restart)
        stop_service
        start_service
        ;;

    status)
        systemctl show "$UNIT" \
            --property=ActiveState \
            --property=SubState \
            --property=MainPID \
            --property=MemoryCurrent \
            --property=NRestarts
        ;;

    logs)
        journalctl -u "$UNIT" -n 40 --no-pager
        ;;

    follow)
        journalctl -u "$UNIT" -f
        ;;

    *)
        echo "Usage: $0 {start|stop|restart|status|logs|follow}"
        exit 1
        ;;

esac
