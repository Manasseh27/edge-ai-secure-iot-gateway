#!/usr/bin/env bash

set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
    echo "[ERROR] Run using sudo."
    exit 1
fi

echo "[INFO] Removing virtual campus network..."

ovs-vsctl --if-exists del-br iot-bridge

for device in camera hvac lock printer server; do

    namespace="iot-$device"
    interface="veth-$device"

    if ip netns list | awk '{print $1}' | grep -Fxq "$namespace"; then

        if [[ -n "$(ip netns pids "$namespace")" ]]; then
            echo "[WARNING] Processes remain in $namespace"
            echo "Stop device processes before deleting it."
            exit 1
        fi

        ip netns del "$namespace"
        echo "[REMOVED] $namespace"
    fi

    if ip link show "$interface" >/dev/null 2>&1; then
        ip link del "$interface"
    fi
done

echo "[SUCCESS] Virtual network removed."
