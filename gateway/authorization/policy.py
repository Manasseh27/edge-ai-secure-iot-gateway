"""Strict device communication policy loading and matching.

This module evaluates communication scope only.
It does not authenticate devices, grant network access,
or modify network enforcement state.
"""

import hashlib
import json
import re

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]

DEFAULT_POLICY = ROOT / "config/authorization.yaml"

DEFAULT_INVENTORY = ROOT / "config/devices.yaml"

SUPPORTED_PROTOCOLS = frozenset({"tcp", "udp"})


class PolicyError(ValueError):
    """Invalid authorization policy or inventory."""


class StrictLoader(yaml.SafeLoader):
    """Safe YAML loader rejecting duplicate mapping keys."""


def construct_unique_mapping(loader, node):

    result = {}

    for key_node, value_node in node.value:

        key = loader.construct_object(key_node)

        try:
            duplicate = key in result
        except TypeError as error:
            raise PolicyError(
                "Invalid YAML mapping key"
            ) from error

        if duplicate:
            raise PolicyError(
                f"Duplicate YAML key: {key}"
            )

        result[key] = loader.construct_object(value_node)

    return result


StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    construct_unique_mapping
)


def read_yaml(path):

    try:

        with Path(path).open(encoding="utf-8") as source:

            return yaml.load(
                source,
                Loader=StrictLoader
            )

    except (OSError, yaml.YAMLError) as error:

        raise PolicyError(
            f"Cannot load configuration: {path}"
        ) from error


def exact_fields(value, expected, label):

    if not isinstance(value, dict):

        raise PolicyError(
            f"{label} must be a mapping"
        )

    if set(value) != set(expected):

        raise PolicyError(
            f"Invalid fields in {label}"
        )


def valid_text(value, label, maximum=200):

    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > maximum
        or not value.isprintable()
    ):

        raise PolicyError(
            f"Invalid {label}"
        )

    return value


def valid_device_id(value):

    if (
        not isinstance(value, str)
        or not re.fullmatch(
            r"IOT-[0-9]{3}",
            value
        )
    ):

        raise PolicyError(
            "Invalid device identifier"
        )

    return value


def valid_ipv4(value):

    if not isinstance(value, str):

        raise PolicyError(
            "IPv4 address must be a string"
        )

    try:

        address = IPv4Address(value)

    except ValueError as error:

        raise PolicyError(
            "Invalid IPv4 address"
        ) from error

    if str(address) != value:

        raise PolicyError(
            "IPv4 address must be canonical"
        )

    return str(address)


def valid_port(value):

    if type(value) is not int or not 1 <= value <= 65535:

        raise PolicyError(
            "Invalid destination port"
        )

    return value


def valid_protocol(value):

    if (
        not isinstance(value, str)
        or value not in SUPPORTED_PROTOCOLS
    ):

        raise PolicyError(
            "Unsupported transport protocol"
        )

    return value


@dataclass(frozen=True, slots=True)
class DeviceEndpoint:

    device_id: str

    ip_address: str


@dataclass(frozen=True, slots=True)
class AuthorizationRule:

    rule_id: str

    source_device: str

    destination_device: str

    protocol: str

    destination_port: int

    purpose: str


@dataclass(frozen=True, slots=True)
class PolicyMatch:

    matched: bool

    reason: str

    policy_version: str

    policy_sha256: str

    rule_id: str | None = None

    destination_device: str | None = None


@dataclass(frozen=True, slots=True)
class AuthorizationPolicy:

    policy_version: str

    policy_sha256: str

    endpoints: tuple[DeviceEndpoint, ...]

    rules: tuple[AuthorizationRule, ...]

    def match(
        self,
        source_device,
        source_ip,
        destination_ip,
        protocol,
        destination_port
    ):

        def result(
            reason,
            rule=None,
            destination=None
        ):

            return PolicyMatch(
                matched=rule is not None,
                reason=reason,
                policy_version=self.policy_version,
                policy_sha256=self.policy_sha256,
                rule_id=(
                    rule.rule_id
                    if rule is not None
                    else None
                ),
                destination_device=destination
            )

        try:

            valid_device_id(source_device)

            valid_ipv4(source_ip)

            valid_ipv4(destination_ip)

            valid_protocol(protocol)

            valid_port(destination_port)

        except PolicyError:

            return result(
                "INVALID_COMMUNICATION_REQUEST"
            )

        by_id = {
            endpoint.device_id: endpoint
            for endpoint in self.endpoints
        }

        by_ip = {
            endpoint.ip_address: endpoint
            for endpoint in self.endpoints
        }

        source = by_id.get(source_device)

        if source is None:

            return result(
                "UNKNOWN_SOURCE_DEVICE"
            )

        if source.ip_address != source_ip:

            return result(
                "SOURCE_IDENTITY_ADDRESS_MISMATCH"
            )

        destination = by_ip.get(destination_ip)

        if destination is None:

            return result(
                "UNKNOWN_DESTINATION"
            )

        for rule in self.rules:

            if (
                rule.source_device == source_device

                and rule.destination_device
                == destination.device_id

                and rule.protocol == protocol

                and rule.destination_port
                == destination_port
            ):

                return result(
                    "COMMUNICATION_POLICY_MATCHED",
                    rule,
                    destination.device_id
                )

        return result(
            "NO_MATCHING_COMMUNICATION_POLICY",
            destination=destination.device_id
        )


def load_inventory(path=DEFAULT_INVENTORY):

    configuration = read_yaml(path)

    if not isinstance(configuration, dict):

        raise PolicyError("Invalid inventory")

    network = configuration.get("network")

    devices = configuration.get("devices")

    if (
        not isinstance(network, dict)
        or not isinstance(devices, list)
        or not devices
    ):

        raise PolicyError("Invalid inventory structure")

    try:

        subnet_value = network.get("subnet")

        if not isinstance(subnet_value, str):

            raise ValueError("Invalid subnet")

        subnet = IPv4Network(
            subnet_value,
            strict=True
        )

        gateway = IPv4Address(
            valid_ipv4(network.get("gateway_ip"))
        )

    except ValueError as error:

        raise PolicyError(
            "Invalid inventory network"
        ) from error

    reserved = {
        subnet.network_address,
        subnet.broadcast_address
    }

    if gateway not in subnet or gateway in reserved:

        raise PolicyError(
            "Invalid gateway address"
        )

    reserved.add(gateway)

    endpoints = []

    known_ids = set()

    known_addresses = set()

    for device in devices:

        if not isinstance(device, dict):

            raise PolicyError(
                "Invalid inventory device"
            )

        device_id = valid_device_id(
            device.get("id")
        )

        address = valid_ipv4(
            device.get("ip")
        )

        ip = IPv4Address(address)

        if ip not in subnet or ip in reserved:

            raise PolicyError(
                "Device IP outside usable inventory network"
            )

        if device_id in known_ids:

            raise PolicyError(
                "Duplicate inventory device ID"
            )

        if address in known_addresses:

            raise PolicyError(
                "Duplicate inventory device address"
            )

        known_ids.add(device_id)

        known_addresses.add(address)

        endpoints.append(
            DeviceEndpoint(
                device_id=device_id,
                ip_address=address
            )
        )

    return tuple(
        sorted(
            endpoints,
            key=lambda endpoint: endpoint.device_id
        )
    )


def load_policy(
    policy_path=DEFAULT_POLICY,
    inventory_path=DEFAULT_INVENTORY
):

    endpoints = load_inventory(inventory_path)

    device_ids = {
        endpoint.device_id
        for endpoint in endpoints
    }

    configuration = read_yaml(policy_path)

    exact_fields(
        configuration,
        {"authorization"},
        "authorization configuration"
    )

    policy = configuration["authorization"]

    exact_fields(
        policy,
        {
            "policy_version",
            "default_action",
            "enforcement",
            "rules"
        },
        "authorization policy"
    )

    version = policy["policy_version"]

    if (
        not isinstance(version, str)
        or not re.fullmatch(
            r"(0|[1-9][0-9]*)\."
            r"(0|[1-9][0-9]*)\."
            r"(0|[1-9][0-9]*)",
            version
        )
    ):

        raise PolicyError(
            "Invalid policy version"
        )

    if policy["default_action"] != "deny":

        raise PolicyError(
            "Authorization must default to deny"
        )

    enforcement = policy["enforcement"]

    exact_fields(
        enforcement,
        {
            "mode",
            "automatic_authorization",
            "automatic_quarantine"
        },
        "enforcement configuration"
    )

    if (
        enforcement["mode"] != "advisory"

        or enforcement["automatic_authorization"]
        is not False

        or enforcement["automatic_quarantine"]
        is not False
    ):

        raise PolicyError(
            "Only advisory enforcement is supported"
        )

    if not isinstance(policy["rules"], list):

        raise PolicyError(
            "Authorization rules must be a list"
        )

    rules = []

    rule_ids = set()

    scopes = set()

    for item in policy["rules"]:

        exact_fields(
            item,
            {
                "rule_id",
                "source_device",
                "destination_device",
                "protocol",
                "destination_port",
                "purpose"
            },
            "authorization rule"
        )

        rule_id = valid_text(
            item["rule_id"],
            "rule identifier",
            64
        )

        if not re.fullmatch(
            r"AUTHZ-[0-9]{3,}",
            rule_id
        ):

            raise PolicyError(
                "Invalid rule identifier format"
            )

        source = valid_device_id(
            item["source_device"]
        )

        destination = valid_device_id(
            item["destination_device"]
        )

        if (
            source not in device_ids
            or destination not in device_ids
        ):

            raise PolicyError(
                "Rule references unknown device"
            )

        if source == destination:

            raise PolicyError(
                "Self-communication rules unsupported"
            )

        protocol = valid_protocol(
            item["protocol"]
        )

        port = valid_port(
            item["destination_port"]
        )

        purpose = valid_text(
            item["purpose"],
            "rule purpose"
        )

        scope = (
            source,
            destination,
            protocol,
            port
        )

        if rule_id in rule_ids:

            raise PolicyError(
                "Duplicate authorization rule ID"
            )

        if scope in scopes:

            raise PolicyError(
                "Duplicate communication scope"
            )

        rule_ids.add(rule_id)

        scopes.add(scope)

        rules.append(
            AuthorizationRule(
                rule_id=rule_id,
                source_device=source,
                destination_device=destination,
                protocol=protocol,
                destination_port=port,
                purpose=purpose
            )
        )

    rules = tuple(
        sorted(
            rules,
            key=lambda rule: rule.rule_id
        )
    )

    canonical = {

        "policy_version": version,

        "default_action": "deny",

        "enforcement": enforcement,

        "endpoints": [
            {
                "device_id": item.device_id,
                "ip_address": item.ip_address
            }
            for item in endpoints
        ],

        "rules": [
            {
                "rule_id": rule.rule_id,
                "source_device": rule.source_device,
                "destination_device": rule.destination_device,
                "protocol": rule.protocol,
                "destination_port": rule.destination_port,
                "purpose": rule.purpose
            }
            for rule in rules
        ]
    }

    encoded = json.dumps(
        canonical,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    ).encode("utf-8")

    digest = hashlib.sha256(encoded).hexdigest()

    return AuthorizationPolicy(
        policy_version=version,
        policy_sha256=digest,
        endpoints=endpoints,
        rules=rules
    )
