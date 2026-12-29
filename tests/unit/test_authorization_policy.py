from dataclasses import FrozenInstanceError

import pytest
import yaml

from gateway.authorization.policy import (
    DEFAULT_INVENTORY,
    DEFAULT_POLICY,
    PolicyError,
    load_policy
)


@pytest.fixture
def policy():

    return load_policy()


@pytest.fixture
def configuration():

    return yaml.safe_load(
        DEFAULT_POLICY.read_text()
    )


def save_configuration(tmp_path, configuration):

    path = tmp_path / "authorization.yaml"

    path.write_text(
        yaml.safe_dump(configuration)
    )

    return path


@pytest.mark.parametrize(
    "device,source_ip,protocol,port,rule_id",
    [
        ("IOT-001", "10.10.10.11", "udp", 5000, "AUTHZ-001"),
        ("IOT-002", "10.10.10.12", "tcp", 8080, "AUTHZ-002"),
        ("IOT-003", "10.10.10.13", "tcp", 8080, "AUTHZ-003"),
        ("IOT-004", "10.10.10.14", "tcp", 8080, "AUTHZ-004")
    ]
)
def test_legitimate_communication(
    policy,
    device,
    source_ip,
    protocol,
    port,
    rule_id
):

    result = policy.match(
        device,
        source_ip,
        "10.10.10.15",
        protocol,
        port
    )

    assert result.matched

    assert result.rule_id == rule_id

    assert result.destination_device == "IOT-005"

    assert result.reason == "COMMUNICATION_POLICY_MATCHED"


@pytest.mark.parametrize(
    "device,source,destination,protocol,port",
    [
        ("IOT-001", "10.10.10.11", "10.10.10.14", "tcp", 8080),
        ("IOT-001", "10.10.10.11", "10.10.10.15", "tcp", 445),
        ("IOT-001", "10.10.10.11", "10.10.10.15", "tcp", 5000),
        ("IOT-002", "10.10.10.12", "10.10.10.15", "udp", 5000),
        ("IOT-003", "10.10.10.13", "10.10.10.11", "tcp", 8080),
        ("IOT-004", "10.10.10.14", "10.10.10.15", "tcp", 22),
        ("IOT-005", "10.10.10.15", "10.10.10.11", "tcp", 8080),
        ("IOT-001", "10.10.10.11", "10.10.10.11", "udp", 5000)
    ]
)
def test_unapproved_communication(
    policy,
    device,
    source,
    destination,
    protocol,
    port
):

    result = policy.match(
        device,
        source,
        destination,
        protocol,
        port
    )

    assert not result.matched

    assert result.rule_id is None

    assert result.reason == (
        "NO_MATCHING_COMMUNICATION_POLICY"
    )


@pytest.mark.parametrize(
    "destination",
    [
        "10.10.10.1",
        "10.10.10.99",
        "192.168.1.1",
        "8.8.8.8"
    ]
)
def test_unknown_destination(policy, destination):

    result = policy.match(
        "IOT-001",
        "10.10.10.11",
        destination,
        "udp",
        5000
    )

    assert not result.matched

    assert result.reason == "UNKNOWN_DESTINATION"


def test_unknown_identity(policy):

    result = policy.match(
        "IOT-999",
        "10.10.10.11",
        "10.10.10.15",
        "udp",
        5000
    )

    assert not result.matched

    assert result.reason == "UNKNOWN_SOURCE_DEVICE"


def test_source_identity_mismatch(policy):

    result = policy.match(
        "IOT-001",
        "10.10.10.12",
        "10.10.10.15",
        "udp",
        5000
    )

    assert not result.matched

    assert result.reason == (
        "SOURCE_IDENTITY_ADDRESS_MISMATCH"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        (0, None),
        (0, "../device"),
        (1, "invalid"),
        (1, 123),
        (2, "::1"),
        (3, "icmp"),
        (3, "TCP"),
        (3, None),
        (4, True),
        (4, 0),
        (4, -1),
        (4, 65536),
        (4, "5000"),
        (4, 5000.0)
    ]
)
def test_malformed_request(policy, field, value):

    request = [
        "IOT-001",
        "10.10.10.11",
        "10.10.10.15",
        "udp",
        5000
    ]

    request[field] = value

    result = policy.match(*request)

    assert not result.matched

    assert result.reason == (
        "INVALID_COMMUNICATION_REQUEST"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("policy_version", "invalid"),
        ("policy_version", True),
        ("default_action", "allow"),
        ("rules", {}),
        ("unexpected", True)
    ]
)
def test_invalid_policy(
    tmp_path,
    configuration,
    field,
    value
):

    configuration["authorization"][field] = value

    with pytest.raises(PolicyError):

        load_policy(
            save_configuration(tmp_path, configuration)
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("mode", "enforce"),
        ("automatic_authorization", True),
        ("automatic_authorization", 0),
        ("automatic_quarantine", True),
        ("automatic_quarantine", "false")
    ]
)
def test_enforcement_guard(
    tmp_path,
    configuration,
    field,
    value
):

    configuration["authorization"]["enforcement"][field] = value

    with pytest.raises(PolicyError):

        load_policy(
            save_configuration(tmp_path, configuration)
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("rule_id", "invalid"),
        ("source_device", "IOT-999"),
        ("destination_device", "IOT-999"),
        ("destination_device", "IOT-001"),
        ("protocol", "any"),
        ("destination_port", True),
        ("destination_port", 0),
        ("destination_port", 65536),
        ("destination_port", "5000"),
        ("purpose", ""),
        ("unexpected", True)
    ]
)
def test_invalid_rule(
    tmp_path,
    configuration,
    field,
    value
):

    configuration["authorization"]["rules"][0][field] = value

    with pytest.raises(PolicyError):

        load_policy(
            save_configuration(tmp_path, configuration)
        )


def test_duplicate_rule_id(
    tmp_path,
    configuration
):

    rules = configuration["authorization"]["rules"]

    rules[1]["rule_id"] = rules[0]["rule_id"]

    with pytest.raises(PolicyError):

        load_policy(
            save_configuration(tmp_path, configuration)
        )


def test_duplicate_scope(
    tmp_path,
    configuration
):

    rules = configuration["authorization"]["rules"]

    duplicate = dict(rules[0])

    duplicate["rule_id"] = "AUTHZ-999"

    rules.append(duplicate)

    with pytest.raises(PolicyError):

        load_policy(
            save_configuration(tmp_path, configuration)
        )


def test_duplicate_yaml_keys(tmp_path):

    path = tmp_path / "duplicate.yaml"

    path.write_text(
        "authorization:\n"
        "  default_action: deny\n"
        "  default_action: allow\n"
    )

    with pytest.raises(PolicyError):

        load_policy(path)


@pytest.mark.parametrize(
    "field,value",
    [
        ("id", "IOT-002"),
        ("ip", "10.10.10.12"),
        ("ip", "10.10.10.1"),
        ("ip", "10.10.10.0"),
        ("ip", "10.10.10.255"),
        ("ip", "192.168.1.10"),
        ("ip", "invalid")
    ]
)
def test_invalid_inventory(
    tmp_path,
    field,
    value
):

    inventory = yaml.safe_load(
        DEFAULT_INVENTORY.read_text()
    )

    inventory["devices"][0][field] = value

    path = tmp_path / "devices.yaml"

    path.write_text(
        yaml.safe_dump(inventory)
    )

    with pytest.raises(PolicyError):

        load_policy(
            inventory_path=path
        )


def test_policy_is_immutable(policy):

    with pytest.raises(FrozenInstanceError):

        policy.policy_version = "2.0.0"


def test_rule_is_immutable(policy):

    with pytest.raises(FrozenInstanceError):

        policy.rules[0].destination_port = 445


def test_deterministic_fingerprint(policy):

    second = load_policy()

    assert policy.policy_sha256 == second.policy_sha256

    assert len(policy.policy_sha256) == 64


def test_rule_order_independent_fingerprint(
    tmp_path,
    policy,
    configuration
):

    configuration["authorization"]["rules"].reverse()

    second = load_policy(
        save_configuration(tmp_path, configuration)
    )

    assert policy.policy_sha256 == second.policy_sha256


def test_policy_change_changes_fingerprint(
    tmp_path,
    policy,
    configuration
):

    configuration["authorization"]["rules"][0][
        "destination_port"
    ] = 5001

    second = load_policy(
        save_configuration(tmp_path, configuration)
    )

    assert policy.policy_sha256 != second.policy_sha256


def test_inventory_change_changes_fingerprint(
    tmp_path,
    policy
):

    inventory = yaml.safe_load(
        DEFAULT_INVENTORY.read_text()
    )

    inventory["devices"][0]["ip"] = "10.10.10.21"

    path = tmp_path / "devices.yaml"

    path.write_text(
        yaml.safe_dump(inventory)
    )

    second = load_policy(
        inventory_path=path
    )

    assert policy.policy_sha256 != second.policy_sha256


def test_empty_policy_denies_all(
    tmp_path,
    configuration
):

    configuration["authorization"]["rules"] = []

    policy = load_policy(
        save_configuration(tmp_path, configuration)
    )

    result = policy.match(
        "IOT-001",
        "10.10.10.11",
        "10.10.10.15",
        "udp",
        5000
    )

    assert not result.matched


def test_policy_match_is_not_network_authorization(policy):

    result = policy.match(
        "IOT-001",
        "10.10.10.11",
        "10.10.10.15",
        "udp",
        5000
    )

    assert result.matched

    assert not hasattr(
        result,
        "network_authorization_granted"
    )
