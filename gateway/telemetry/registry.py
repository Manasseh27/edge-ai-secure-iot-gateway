from pathlib import Path
from ipaddress import ip_address

import yaml

from gateway.telemetry.schema import Endpoint


ROOT = Path(__file__).resolve().parents[2]


class DeviceRegistry:

    def __init__(self, config_path=None):

        path = Path(
            config_path
            or ROOT / "config/devices.yaml"
        )

        with path.open() as source:
            config = yaml.safe_load(source)

        self.devices_by_ip = {}
        self.devices_by_id = {}

        for device in config["devices"]:

            address = str(ip_address(device["ip"]))
            device_id = device["id"]

            if address in self.devices_by_ip:
                raise ValueError(
                    f"Duplicate device IP: {address}"
                )

            if device_id in self.devices_by_id:
                raise ValueError(
                    f"Duplicate device ID: {device_id}"
                )

            self.devices_by_ip[address] = device
            self.devices_by_id[device_id] = device

    def resolve(self, address):

        if address is None:
            return None

        address = str(ip_address(address))

        return self.devices_by_ip.get(address)

    def endpoint(self, address=None, port=None):

        if address is not None:
            address = str(ip_address(address))

        if port is not None:
            port = int(port)

            if not 0 <= port <= 65535:
                raise ValueError(
                    f"Invalid network port: {port}"
                )

        device = self.resolve(address)

        if device is None:
            return Endpoint(
                ip=address,
                port=port
            )

        return Endpoint(
            ip=address,
            port=port,
            device_id=device["id"],
            device_name=device["name"],
            device_type=device["type"]
        )

    def all_devices(self):
        return list(self.devices_by_id.values())

    def __len__(self):
        return len(self.devices_by_id)
