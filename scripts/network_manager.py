#!/usr/bin/env python3

import argparse
import fcntl
import json
import os
import subprocess
import sys

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]

NETWORK_DIR = ROOT / "infrastructure/network"

RUNTIME = Path("/run/edge-ai-secure-iot-gateway")

with (ROOT / "config/devices.yaml").open() as source:
    CONFIG = yaml.safe_load(source)

BRIDGE = CONFIG["network"]["bridge"]

MIRROR = CONFIG["network"]["mirror_interface"]

DEVICES = CONFIG["devices"]

NAMESPACES = {
    device["namespace"] for device in DEVICES
}

HOST_INTERFACES = {
    device["host_interface"] for device in DEVICES
}

EXPECTED_PORTS = HOST_INTERFACES | {MIRROR}


def execute(command, check=True):
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=check,
        timeout=30
    )


def run_script(name):
    subprocess.run(
        ["bash", str(NETWORK_DIR / name)],
        check=True,
        timeout=120
    )


def bridge_exists():
    result = execute(
        ["ovs-vsctl", "br-exists", BRIDGE],
        check=False
    )

    if result.returncode not in (0, 2):
        raise RuntimeError(result.stderr.strip())

    return result.returncode == 0


def existing_namespaces():
    result = execute(["ip", "netns", "list"])

    return {
        line.split()[0]
        for line in result.stdout.splitlines()
        if line.strip()
    }


def interface_exists(name):
    return Path("/sys/class/net", name).exists()


def bridge_ports():
    if not bridge_exists():
        return set()

    result = execute(
        ["ovs-vsctl", "list-ports", BRIDGE]
    )

    return set(result.stdout.split())


def namespace_pids(namespace):
    result = execute(
        ["ip", "netns", "pids", namespace]
    )

    return result.stdout.split()


def assert_project_bridge():
    if not bridge_exists():
        return

    unexpected = bridge_ports() - EXPECTED_PORTS

    if unexpected:
        raise RuntimeError(
            "Unexpected ports attached to project bridge: "
            + ", ".join(sorted(unexpected))
        )


def inspect_network():
    namespaces = existing_namespaces()

    present_namespaces = NAMESPACES & namespaces

    present_interfaces = {
        name for name in HOST_INTERFACES
        if interface_exists(name)
    }

    bridge = bridge_exists()

    if (
        bridge
        and present_namespaces == NAMESPACES
        and present_interfaces == HOST_INTERFACES
        and interface_exists(MIRROR)
        and bridge_ports() == EXPECTED_PORTS
    ):
        return "READY"

    if (
        bridge
        and not present_namespaces
        and not present_interfaces
    ):
        return "STALE"

    if (
        not bridge
        and not present_namespaces
        and not present_interfaces
        and not interface_exists(MIRROR)
        and not interface_exists(BRIDGE)
    ):
        return "ABSENT"

    return "PARTIAL"


def configure_ipv6():
    interfaces = HOST_INTERFACES | {BRIDGE, MIRROR}

    for interface in sorted(interfaces):
        execute([
            "sysctl",
            "-qw",
            f"net.ipv6.conf.{interface}.disable_ipv6=1"
        ])


def verify_network():
    run_script("verify_network.sh")


def start_network():
    assert_project_bridge()

    state = inspect_network()

    print(f"[NETWORK] Current state: {state}", flush=True)

    if state == "READY":
        print("[SKIP] Existing network is present")

        verify_network()

        return

    if state == "PARTIAL":
        raise RuntimeError(
            "Partial network state detected. "
            "Automatic destructive recovery refused."
        )

    if state == "STALE":
        print("[RECOVERY] Removing stale project bridge")

        execute([
            "ovs-vsctl",
            "--if-exists",
            "del-br",
            BRIDGE
        ])

    print("[NETWORK] Creating virtual IoT network")

    run_script("setup_network.sh")

    configure_ipv6()

    verify_network()

    print("[SUCCESS] Laboratory network ready")


def stop_network():
    assert_project_bridge()

    namespaces = existing_namespaces()

    active = {}

    for namespace in sorted(NAMESPACES & namespaces):
        pids = namespace_pids(namespace)

        if pids:
            active[namespace] = pids

    if active:
        raise RuntimeError(
            "Network teardown refused: active processes "
            + json.dumps(active)
        )

    state = inspect_network()

    if state == "ABSENT":
        print("[SKIP] Network already stopped")
        return

    if state == "PARTIAL":
        raise RuntimeError(
            "Partial network detected; "
            "manual inspection required."
        )

    if state == "STALE":
        execute([
            "ovs-vsctl",
            "--if-exists",
            "del-br",
            BRIDGE
        ])
    else:
        run_script("teardown_network.sh")

    print("[SUCCESS] Laboratory network stopped")


def status_network():
    state = inspect_network()

    print(f"Network state: {state}")
    print(f"Bridge: {BRIDGE}")
    print(f"Mirror: {MIRROR}")

    namespaces = existing_namespaces()

    print(
        f"Namespaces: "
        f"{len(NAMESPACES & namespaces)}/{len(NAMESPACES)}"
    )

    interfaces = sum(
        interface_exists(name)
        for name in HOST_INTERFACES
    )

    print(
        f"Device interfaces: "
        f"{interfaces}/{len(HOST_INTERFACES)}"
    )

    return 0 if state == "READY" else 1


def main():
    parser = argparse.ArgumentParser(
        description="Edge AI laboratory network manager"
    )

    parser.add_argument(
        "action",
        choices=["start", "stop", "status"]
    )

    args = parser.parse_args()

    if os.geteuid() != 0:
        print("[ERROR] Root privileges required")
        return 1

    try:
        RUNTIME.mkdir(mode=0o700, exist_ok=True)

        info = RUNTIME.lstat()

        if (
            not RUNTIME.is_dir()
            or RUNTIME.is_symlink()
            or info.st_uid != 0
            or info.st_mode & 0o777 != 0o700
        ):
            raise RuntimeError("Unsafe runtime directory")

        with (RUNTIME / "network.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)

            if args.action == "start":
                start_network()

            elif args.action == "stop":
                stop_network()

            else:
                return status_network()

    except Exception as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
