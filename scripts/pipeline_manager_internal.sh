#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PYTHON="$ROOT/.venv/bin/python"

INGESTION_UNIT="edge-gateway-ingestion.service"
ACCOUNTING_UNIT="edge-gateway-accounting.service"

RUNTIME="/run/edge-ai-secure-iot-gateway"

ACTION="${1:-status}"

NEW_UNITS=()

info() {
    printf '[INFO] %s\n' "$*"
}

fail() {
    printf '[ERROR] %s\n' "$*" >&2
    return 1
}

active() {
    systemctl is-active --quiet "$1"
}

rollback() {
    local i

    for ((i=${#NEW_UNITS[@]}-1; i>=0; i--)); do
        sudo systemctl stop "${NEW_UNITS[$i]}" || true
    done
}

preflight() {

    [[ -x "$PYTHON" ]] || {
        fail "Python virtual environment missing"
        return 1
    }

    [[ -f "$ROOT/gateway/telemetry/ingestion.py" ]] || {
        fail "Ingestion module missing"
        return 1
    }

    [[ -f "$ROOT/gateway/features/worker.py" ]] || {
        fail "Accounting worker missing"
        return 1
    }

    active edge-gateway-zeek.service || {
        fail "Zeek service is not active"
        return 1
    }

    active edge-gateway-suricata.service || {
        fail "Suricata service is not active"
        return 1
    }

    [[ -d "$ROOT/database/telemetry/data" ]] || {
        fail "Telemetry database directory missing"
        return 1
    }
}

start_unit() {

    local unit="$1"
    local module="$2"

    if active "$unit"; then
        info "$unit already running"
        return 0
    fi

    if pgrep -f "[p]ython.*-m ${module}" >/dev/null; then
        fail "Unmanaged worker detected: $module"
        return 1
    fi

    info "Starting $unit"

    if ! sudo systemd-run \
        --unit="$unit" \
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
        "$PYTHON" -m "$module"; then

        fail "Unable to launch $unit"
        return 1
    fi

    NEW_UNITS+=("$unit")

    sleep 2

    if ! active "$unit"; then

        sudo journalctl \
            -u "$unit" \
            -n 20 \
            --no-pager || true

        fail "$unit failed startup"
        return 1
    fi

    info "$unit is active"
}

start_pipeline() {

    preflight || return 1

    if ! start_unit \
        "$INGESTION_UNIT" \
        gateway.telemetry.ingestion; then

        rollback
        return 1
    fi

    if ! start_unit \
        "$ACCOUNTING_UNIT" \
        gateway.features.worker; then

        rollback
        return 1
    fi

    info "Telemetry processing pipeline started"
}

stop_pipeline() {

    local unit

    for unit in "$ACCOUNTING_UNIT" "$INGESTION_UNIT"; do

        if active "$unit" || \
            [[ "$(systemctl show "$unit" \
                -p LoadState --value)" == "loaded" ]]; then

            sudo systemctl stop "$unit"
        fi

        info "$unit stopped"
    done
}

status_pipeline() {

    printf '\n===== TELEMETRY PIPELINE STATUS =====\n'

    local unit

    for unit in "$INGESTION_UNIT" "$ACCOUNTING_UNIT"; do

        printf '\n%s\n' "$unit"

        systemctl show "$unit" \
            --property=ActiveState \
            --property=SubState \
            --property=MainPID \
            --property=NRestarts \
            --property=MemoryCurrent \
            --no-pager || true
    done
}

logs_pipeline() {

    sudo journalctl \
        -u "$INGESTION_UNIT" \
        -u "$ACCOUNTING_UNIT" \
        -n 40 \
        --no-pager
}

case "$ACTION" in
    start)
        start_pipeline
        ;;
    stop)
        stop_pipeline
        ;;
    restart)
        stop_pipeline
        start_pipeline
        ;;
    status)
        status_pipeline
        ;;
    logs)
        logs_pipeline
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|logs}"
        exit 1
        ;;
esac
