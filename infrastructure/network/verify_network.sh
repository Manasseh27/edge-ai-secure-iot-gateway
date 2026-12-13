#!/usr/bin/env bash

set -uo pipefail

if [[ "$EUID" -ne 0 ]]; then
    echo "[ERROR] Run using sudo."
    exit 1
fi

FAILED=0

echo "========================================"
echo " EDGE AI SECURE IoT GATEWAY"
echo " Network Verification"
echo "========================================"

for address in 11 12 13 14 15; do

    if ping -c 2 -W 2 "10.10.10.$address" >/dev/null 2>&1; then
        echo "[PASS] Gateway -> 10.10.10.$address"
    else
        echo "[FAIL] Gateway -> 10.10.10.$address"
        FAILED=$((FAILED + 1))
    fi

done

echo "===== CROSS-DEVICE CONNECTIVITY ====="

if ip netns exec iot-camera \
    ping -c 2 -W 2 10.10.10.15 >/dev/null 2>&1; then

    echo "[PASS] Camera -> File Server"

else

    echo "[FAIL] Camera -> File Server"
    FAILED=$((FAILED + 1))

fi

echo "===== EXTERNAL ROUTE ISOLATION ====="

for device in camera hvac lock printer server; do

    if ip -n "iot-$device" route get 1.1.1.1 >/dev/null 2>&1; then

        echo "[FAIL] $device has an external route"
        FAILED=$((FAILED + 1))

    else

        echo "[PASS] $device has no external route"

    fi

done

echo "===== TRAFFIC MIRROR ====="

if ovs-vsctl get Bridge iot-bridge mirrors | grep -qE '[0-9a-f]{8}-'; then
    echo "[PASS] Mirror configured"
else
    echo "[FAIL] Mirror missing"
    FAILED=$((FAILED + 1))
fi

echo "========================================"

if [[ "$FAILED" -eq 0 ]]; then
    echo "[SUCCESS] All network checks passed."
    exit 0
else
    echo "[FAILURE] $FAILED checks failed."
    exit 1
fi
