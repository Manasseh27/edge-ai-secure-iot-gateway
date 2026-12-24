import sqlite3

from copy import deepcopy

import pytest

from gateway.identity.registry import (
    IdentityStore,
    InventoryDriftError,
    normalize_device,
    inventory_fingerprint,
    private_connection
)


DEVICES = [
    {
        "id": "IOT-001",
        "ip": "10.10.10.11",
        "name": "IP Camera",
        "type": "camera"
    },
    {
        "id": "IOT-002",
        "ip": "10.10.10.12",
        "name": "HVAC Controller",
        "type": "hvac"
    }
]


@pytest.fixture
def store():

    connection = sqlite3.connect(":memory:")

    identities = IdentityStore(connection)

    yield identities

    connection.close()


def test_initial_registration(store):

    result = store.sync_inventory(
        DEVICES, "test-actor"
    )

    assert result["registered"] == 2
    assert result["unchanged"] == 0


def test_registered_device_not_enrolled(store):

    store.sync_inventory(
        DEVICES, "test-actor"
    )

    assert store.resolve(
        "IOT-001"
    )["identity_state"] == "registered"


def test_idempotent_registration(store):

    store.sync_inventory(
        DEVICES, "test-actor"
    )

    result = store.sync_inventory(
        DEVICES, "test-actor"
    )

    assert result["registered"] == 0
    assert result["unchanged"] == 2
    assert len(store.audit_history()) == 2


def test_address_resolution(store):

    store.sync_inventory(
        DEVICES, "test-actor"
    )

    result = store.resolve_address(
        "10.10.10.11"
    )

    assert result["device_id"] == "IOT-001"


def test_unknown_identity(store):

    assert store.resolve("unknown") is None


def test_inventory_fingerprint():

    device = normalize_device(DEVICES[0])

    assert len(inventory_fingerprint(device)) == 64

    assert (
        inventory_fingerprint(device)
        == inventory_fingerprint(dict(device))
    )


def test_duplicate_identity(store):

    with pytest.raises(ValueError):

        store.sync_inventory(
            [DEVICES[0], DEVICES[0]],
            "test-actor"
        )


def test_duplicate_ip(store):

    modified = deepcopy(DEVICES)

    modified[1]["ip"] = modified[0]["ip"]

    with pytest.raises(ValueError):

        store.sync_inventory(
            modified, "test-actor"
        )


def test_inventory_drift_rejected(store):

    store.sync_inventory(
        DEVICES, "test-actor"
    )

    modified = deepcopy(DEVICES)

    modified[0]["ip"] = "10.10.10.99"

    with pytest.raises(InventoryDriftError):

        store.sync_inventory(
            modified, "test-actor"
        )

    assert store.resolve(
        "IOT-001"
    )["ip_address"] == "10.10.10.11"


def test_inventory_removal_rejected(store):

    store.sync_inventory(
        DEVICES, "test-actor"
    )

    with pytest.raises(InventoryDriftError):

        store.sync_inventory(
            DEVICES[:1], "test-actor"
        )

    assert len(store.all_devices()) == 2


def test_transaction_rollback(store):

    store.sync_inventory(
        DEVICES, "test-actor"
    )

    modified = [
        {
            "id": "IOT-003",
            "ip": "10.10.10.13",
            "name": "Smart Lock",
            "type": "lock"
        },
        *deepcopy(DEVICES)
    ]

    modified[1]["name"] = "Unexpected Device"

    with pytest.raises(InventoryDriftError):

        store.sync_inventory(
            modified, "test-actor"
        )

    assert store.resolve("IOT-003") is None
    assert len(store.audit_history()) == 2


def test_audit_records_append_only(store):

    store.sync_inventory(
        DEVICES, "test-actor"
    )

    with pytest.raises(sqlite3.IntegrityError):

        with store.connection:

            store.connection.execute("""
                DELETE FROM identity_audit_log
            """)


def test_identity_database_permissions(tmp_path):

    database = tmp_path / "private" / "identity.db"

    connection = private_connection(database)

    try:

        assert database.stat().st_mode & 0o777 == 0o600

        assert (
            database.parent.stat().st_mode & 0o777
            == 0o700
        )

    finally:

        connection.close()


def test_identity_persistence(tmp_path):

    database = tmp_path / "private" / "identity.db"

    connection = private_connection(database)

    try:

        store = IdentityStore(connection)

        store.sync_inventory(
            DEVICES, "test-actor"
        )

    finally:

        connection.close()

    connection = private_connection(
        database, readonly=True
    )

    try:

        store = IdentityStore(
            connection,
            initialize=False
        )

        assert len(store.all_devices()) == 2
        assert len(store.audit_history()) == 2

    finally:

        connection.close()


@pytest.mark.parametrize(
    "identifier",
    ["", "../device", "device name", None]
)
def test_invalid_device_identifiers(identifier):

    device = dict(DEVICES[0])

    device["id"] = identifier

    with pytest.raises(ValueError):

        normalize_device(device)
