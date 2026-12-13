#!/usr/bin/env bash

set -Eeuo pipefail

BRIDGE="iot-bridge"
MIRROR="mirror0"

DEVICES=(camera hvac lock printer server)

if [[ "$EUID" -ne 0 ]]; then
    echo "[ERROR] Run using sudo."
    exit 1
fi

echo "========================================"
echo " EDGE AI SECURE IoT GATEWAY"
echo " Virtual Campus Network Setup"
echo "========================================"

systemctl start openvswitch-switch

if ovs-vsctl br-exists "$BRIDGE"; then
    echo "[ERROR] Bridge already exists."
    exit 1
fi

for device in "${DEVICES[@]}"; do
    if ip netns list | awk '{print $1}' | grep -Fxq "iot-$device"; then
        echo "[ERROR] Namespace iot-$device exists."
        exit 1
    fi

    for interface in "veth-$device" "peer-$device"; do
        if ip link show "$interface" >/dev/null 2>&1; then
            echo "[ERROR] Interface $interface exists."
            exit 1
        fi
    done
done

for interface in "$BRIDGE" "$MIRROR"; do
    if ip link show "$interface" >/dev/null 2>&1; then
        echo "[ERROR] Interface $interface exists."
        exit 1
    fi
done

rollback() {
    trap - ERR
    set +e

    echo "[ERROR] Setup failed. Rolling back..."

    ovs-vsctl --if-exists del-br "$BRIDGE"

    for device in "${DEVICES[@]}"; do
        ip netns del "iot-$device" 2>/dev/null
        ip link del "veth-$device" 2>/dev/null
    done

    exit 1
}

trap rollback ERR

echo "[1/4] Creating Open vSwitch bridge..."

ovs-vsctl add-br "$BRIDGE"
ovs-vsctl set-fail-mode "$BRIDGE" standalone

ip addr add 10.10.10.1/24 dev "$BRIDGE"
ip link set "$BRIDGE" up

create_device() {
    local name="$1"
    local address="$2"
    local mac="$3"

    local namespace="iot-$name"
    local host_interface="veth-$name"
    local peer_interface="peer-$name"

    ip netns add "$namespace"

    ip link add "$host_interface" \
        type veth peer name "$peer_interface"

    ip link set "$peer_interface" netns "$namespace"

    ovs-vsctl add-port "$BRIDGE" "$host_interface"

    ip link set "$host_interface" up

    ip -n "$namespace" link set "$peer_interface" name eth0

    ip -n "$namespace" link set eth0 address "$mac"

    ip -n "$namespace" addr add "$address/24" dev eth0

    ip -n "$namespace" link set lo up

    ip netns exec "$namespace" \
        sysctl -qw net.ipv6.conf.all.disable_ipv6=1

    ip netns exec "$namespace" \
        sysctl -qw net.ipv6.conf.default.disable_ipv6=1

    ip -n "$namespace" link set eth0 up

    echo "[PASS] $namespace - $address"
}

echo "[2/4] Creating IoT devices..."

create_device camera  10.10.10.11 02:00:00:00:00:11
create_device hvac    10.10.10.12 02:00:00:00:00:12
create_device lock    10.10.10.13 02:00:00:00:00:13
create_device printer 10.10.10.14 02:00:00:00:00:14
create_device server  10.10.10.15 02:00:00:00:00:15

echo "[3/4] Creating traffic mirror..."

ovs-vsctl add-port "$BRIDGE" "$MIRROR" \
    -- set Interface "$MIRROR" type=internal

sysctl -qw "net.ipv6.conf.${MIRROR}.disable_ipv6=1"

ip link set "$MIRROR" up
ip link set "$MIRROR" promisc on

ovs-vsctl \
    -- --id=@p get Port "$MIRROR" \
    -- --id=@m create Mirror \
        name=iot-traffic-mirror \
        select-all=true \
        output-port=@p \
    -- set Bridge "$BRIDGE" mirrors=@m

echo "[4/4] Network verification..."

ovs-vsctl show
ip netns list

trap - ERR

echo "========================================"
echo "[SUCCESS] Virtual campus network ready"
echo "Devices: 5"
echo "Subnet: 10.10.10.0/24"
echo "Gateway: 10.10.10.1"
echo "Mirror: mirror0"
echo "========================================"
