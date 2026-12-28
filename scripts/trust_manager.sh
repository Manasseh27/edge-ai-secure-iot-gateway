#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PYTHON="$ROOT/.venv/bin/python"

UNIT="edge-gateway-trust.service"

ACTION="${1:-status}"

COMPONENTS=(
    zeek
    suricata
    ingestion
    accounting
    features
    inference
    risk
    cdcac
)

if [[ "$(id -u)" -eq 0 ]]; then

    echo "[ERROR] Run trust manager as the normal identity owner"

    exit 1

fi

if ! systemctl --user show-environment >/dev/null 2>&1; then

    echo "[ERROR] User systemd manager unavailable"

    exit 1

fi

start_service() {

    if systemctl --user is-active --quiet "$UNIT"; then

        echo "[PASS] Trust service already active"

        return 0

    fi

    if [[ ! -x "$PYTHON" ]]; then

        echo "[ERROR] Project Python environment unavailable"

        return 1

    fi

    for component in "${COMPONENTS[@]}"; do

        if ! systemctl is-active --quiet \
            "edge-gateway-${component}.service"; then

            echo "[ERROR] Required service inactive: $component"

            return 1

        fi

    done

    systemd-run \
        --user \
        --collect \
        --unit="$UNIT" \
        --service-type=exec \
        --description="Edge AI Adaptive Zero-Trust Intelligence" \
        --working-directory="$ROOT" \
        --setenv=PYTHONUNBUFFERED=1 \
        --property=Restart=on-failure \
        --property=RestartSec=10s \
        --property=TimeoutStopSec=45s \
        --property=NoNewPrivileges=yes \
        --property=UMask=0077 \
        --property=StandardOutput=journal \
        --property=StandardError=journal \
        "$PYTHON" \
        -m gateway.trust.worker

    sleep 2

    if systemctl --user is-active --quiet "$UNIT"; then

        echo "[PASS] Adaptive trust service started"

        echo "Enforcement: ADVISORY"

        echo "Automatic authorization: DISABLED"

        echo "Automatic quarantine: DISABLED"

    else

        echo "[ERROR] Trust service failed to start"

        return 1

    fi

}

stop_service() {

    local load_state

    load_state="$(systemctl --user show "$UNIT" \
        --property=LoadState \
        --value 2>/dev/null || true)"

    if [[ "$load_state" == "not-found" ]]; then

        echo "[INFO] Trust service already stopped"

        return 0

    fi

    if [[ -z "$load_state" ]]; then

        echo "[ERROR] Unable to determine trust service state"

        return 1

    fi

    systemctl --user stop "$UNIT"

    echo "[PASS] Adaptive trust service stopped"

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

        systemctl --user show "$UNIT" \
            --property=LoadState \
            --property=ActiveState \
            --property=SubState \
            --property=MainPID \
            --property=InvocationID \
            --property=MemoryCurrent \
            --property=NRestarts \
            --property=ExecMainStatus \
            --property=NoNewPrivileges

        ;;

    logs)

        journalctl --user \
            -u "$UNIT" \
            -n 30 \
            --no-pager

        ;;

    follow)

        journalctl --user \
            -u "$UNIT" \
            -f

        ;;

    *)

        echo "Usage: $0 {start|stop|restart|status|logs|follow}"

        exit 1

        ;;

esac
