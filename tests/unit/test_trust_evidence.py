import json
import sqlite3

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from gateway.trust.engine import TrustEngine

from gateway.trust.evidence import (
    EvidenceError,
    SecurityBinding,
    SecurityEvidenceAdapter,
    connect_telemetry_readonly
)


ROOT = Path(__file__).resolve().parents[2]

NOW = datetime(
    2026, 12, 25, 10, 0, 0,
    tzinfo=timezone.utc
)

TIMESTAMP = (
    NOW - timedelta(seconds=5)
).isoformat()


@pytest.fixture
def binding():

    return SecurityBinding(
        capture_session="zeek-current",
        suricata_session="suricata-current",
        model_version="1.0.0",
        model_manifest_sha256="a" * 64,
        risk_policy_version="1.0.0",
        algorithm_version="1.0.0"
    )


def create_schema(connection):

    connection.executescript("""
        CREATE TABLE capture_quality (
            sensor TEXT,
            session_id TEXT,
            status TEXT
        );

        CREATE TABLE risk_results (
            device_id TEXT,
            capture_session TEXT,
            window_end TEXT,
            model_version TEXT,
            model_manifest_sha256 TEXT,
            policy_version TEXT,
            risk_score REAL,
            risk_level TEXT,
            assessment_status TEXT,
            containment_candidate INTEGER,
            evaluated_at TEXT,
            payload TEXT
        );

        CREATE TABLE cdcac_snapshots (
            snapshot_id TEXT,
            capture_session TEXT,
            suricata_session TEXT,
            algorithm_version TEXT,
            generated_at TEXT,
            status TEXT
        );

        CREATE TABLE security_incidents (
            incident_id TEXT,
            device_path TEXT,
            status TEXT,
            capture_session TEXT
        );
    """)


def insert_risk(
    connection,
    binding,
    **overrides
):

    result = {
        "device_id": "IOT-001",
        "capture_session": binding.capture_session,
        "window_end": TIMESTAMP,
        "model_version": binding.model_version,
        "model_manifest_sha256": (
            binding.model_manifest_sha256
        ),
        "policy_version": binding.risk_policy_version,
        "risk_score": 10.0,
        "risk_level": "normal",
        "assessment_status": "assessed",
        "containment_candidate": False,
        "evaluated_at": TIMESTAMP
    }

    result.update(overrides)

    connection.execute("""
        INSERT INTO risk_results

        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        result["device_id"],
        result["capture_session"],
        result["window_end"],
        result["model_version"],
        result["model_manifest_sha256"],
        result["policy_version"],
        result["risk_score"],
        result["risk_level"],
        result["assessment_status"],
        int(result["containment_candidate"]),
        result["evaluated_at"],
        json.dumps(result)
    ))

    connection.commit()


@pytest.fixture
def environment(binding):

    connection = sqlite3.connect(":memory:")

    create_schema(connection)

    connection.execute("""
        INSERT INTO capture_quality

        VALUES ('zeek', ?, 'validated')
    """, (binding.capture_session,))

    connection.execute("""
        INSERT INTO cdcac_snapshots

        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        "snapshot-001",
        binding.capture_session,
        binding.suricata_session,
        binding.algorithm_version,
        TIMESTAMP,
        "available"
    ))

    insert_risk(connection, binding)

    adapter = SecurityEvidenceAdapter(connection)

    try:

        yield connection, adapter

    finally:

        connection.close()


def collect(adapter, binding):

    return adapter.collect(
        ["IOT-001"],
        binding
    )["IOT-001"]


def test_complete_security_context(
    environment,
    binding
):

    _, adapter = environment

    evidence = collect(adapter, binding)

    assert evidence["risk"]["risk_score"] == 10

    assert evidence["context"]["capture_validated"]

    assert evidence["context"]["active_incident_ids"] == []

    assert evidence["context"][
        "incident_snapshot_id"
    ] == "snapshot-001"

    assert evidence["diagnostics"] == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("capture_session", "old-zeek"),
        ("model_version", "0.9.0"),
        ("model_manifest_sha256", "b" * 64),
        ("risk_policy_version", "2.0.0")
    ]
)
def test_risk_binding_isolation(
    environment,
    binding,
    field,
    value
):

    _, adapter = environment

    changed = replace(
        binding,
        **{field: value}
    )

    evidence = collect(adapter, changed)

    assert evidence["risk"] is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("suricata_session", "old-suricata"),
        ("algorithm_version", "2.0.0")
    ]
)
def test_incident_snapshot_binding(
    environment,
    binding,
    field,
    value
):

    _, adapter = environment

    changed = replace(
        binding,
        **{field: value}
    )

    evidence = collect(adapter, changed)

    assert evidence["context"][
        "active_incident_ids"
    ] is None


def test_latest_unavailable_risk_not_bypassed(
    environment,
    binding
):

    connection, adapter = environment

    newer = (
        NOW - timedelta(seconds=1)
    ).isoformat()

    insert_risk(
        connection,
        binding,
        window_end=newer,
        evaluated_at=newer,
        assessment_status="unavailable",
        risk_score=None,
        risk_level="unknown"
    )

    evidence = collect(adapter, binding)

    assert evidence["risk"][
        "assessment_status"
    ] == "unavailable"

    assert evidence["risk"]["risk_score"] is None


def test_inconsistent_risk_payload(
    environment,
    binding
):

    connection, adapter = environment

    connection.execute("""
        UPDATE risk_results
        SET risk_score = 95
    """)

    connection.commit()

    evidence = collect(adapter, binding)

    assert evidence["risk"] is None

    assert any(
        reason.startswith("RISK_EVIDENCE_INVALID")
        for reason in evidence["diagnostics"]
    )


def test_malformed_risk_json(
    environment,
    binding
):

    connection, adapter = environment

    connection.execute("""
        UPDATE risk_results
        SET payload = 'invalid-json'
    """)

    connection.commit()

    evidence = collect(adapter, binding)

    assert evidence["risk"] is None


def test_unvalidated_capture(
    environment,
    binding
):

    connection, adapter = environment

    connection.execute("""
        UPDATE capture_quality
        SET status = 'rejected'
    """)

    connection.commit()

    evidence = collect(adapter, binding)

    assert not evidence["context"][
        "capture_validated"
    ]


def test_unavailable_cdcac_snapshot(
    environment,
    binding
):

    connection, adapter = environment

    connection.execute("""
        UPDATE cdcac_snapshots
        SET status = 'unavailable'
    """)

    connection.commit()

    evidence = collect(adapter, binding)

    assert evidence["context"][
        "incident_snapshot_at"
    ] is None

    assert evidence["context"][
        "active_incident_ids"
    ] is None


@pytest.mark.parametrize(
    "state,expected",
    [
        ("open", ["INC-001"]),
        ("acknowledged", ["INC-001"]),
        ("investigating", ["INC-001"]),
        ("resolved", []),
        ("closed", [])
    ]
)
def test_incident_lifecycle_association(
    environment,
    binding,
    state,
    expected
):

    connection, adapter = environment

    connection.execute("""
        INSERT INTO security_incidents

        VALUES (?, ?, ?, ?)
    """, (
        "INC-001",
        json.dumps(["IOT-001", "IOT-003"]),
        state,
        "previous-capture-session"
    ))

    connection.commit()

    evidence = collect(adapter, binding)

    assert evidence["context"][
        "active_incident_ids"
    ] == expected


def test_unrelated_incident_not_associated(
    environment,
    binding
):

    connection, adapter = environment

    connection.execute("""
        INSERT INTO security_incidents

        VALUES (?, ?, ?, ?)
    """, (
        "INC-002",
        json.dumps(["IOT-002", "IOT-005"]),
        "open",
        binding.capture_session
    ))

    connection.commit()

    evidence = collect(adapter, binding)

    assert evidence["context"][
        "active_incident_ids"
    ] == []


def test_malformed_incident_path_fails_closed(
    environment,
    binding
):

    connection, adapter = environment

    connection.execute("""
        INSERT INTO security_incidents

        VALUES (?, ?, ?, ?)
    """, (
        "INC-003",
        "invalid-json",
        "open",
        binding.capture_session
    ))

    connection.commit()

    evidence = collect(adapter, binding)

    assert evidence["context"][
        "active_incident_ids"
    ] is None


def test_missing_incident_table(
    environment,
    binding
):

    connection, adapter = environment

    connection.execute(
        "DROP TABLE security_incidents"
    )

    connection.commit()

    with pytest.raises(EvidenceError):

        collect(adapter, binding)


def test_multiple_device_assessment(
    environment,
    binding
):

    _, adapter = environment

    results = adapter.collect(
        ["IOT-001", "IOT-002", "IOT-003"],
        binding
    )

    assert len(results) == 3

    assert results["IOT-001"]["risk"] is not None

    assert results["IOT-002"]["risk"] is None


def test_invalid_device_inventory(
    environment,
    binding
):

    _, adapter = environment

    with pytest.raises(ValueError):

        adapter.collect(
            ["IOT-001", "IOT-001"],
            binding
        )


def test_invalid_model_fingerprint(binding):

    with pytest.raises(ValueError):

        replace(
            binding,
            model_manifest_sha256="invalid"
        )


def test_read_transaction_closed(
    environment,
    binding
):

    connection, adapter = environment

    collect(adapter, binding)

    assert not connection.in_transaction


def test_readonly_database(tmp_path):

    database = tmp_path / "telemetry.db"

    connection = sqlite3.connect(database)

    create_schema(connection)

    connection.close()

    connection = connect_telemetry_readonly(
        database
    )

    try:

        with pytest.raises(
            sqlite3.OperationalError
        ):

            connection.execute("""
                DELETE FROM risk_results
            """)

    finally:

        connection.close()


@pytest.mark.parametrize(
    "active_incident,expected",
    [
        (False, "eligible"),
        (True, "denied")
    ]
)
def test_integrated_trust_decision(
    environment,
    binding,
    active_incident,
    expected
):

    connection, adapter = environment

    if active_incident:

        connection.execute("""
            INSERT INTO security_incidents

            VALUES (?, ?, ?, ?)
        """, (
            "INC-004",
            json.dumps(["IOT-001", "IOT-005"]),
            "open",
            "previous-session"
        ))

        connection.commit()

    configuration = yaml.safe_load(
        (ROOT / "config/trust.yaml").read_text()
    )["trust"]

    engine = TrustEngine(configuration)

    identity = {
        "device_id": "IOT-001",
        "identity_state": "enrolled",
        "credential_state": "active",
        "revision": 3,
        "credential_fingerprint": "c" * 64,
        "last_verified_at": int(NOW.timestamp()) - 10
    }

    evidence = collect(adapter, binding)

    result = engine.evaluate(
        identity,
        evidence["risk"],
        evidence["context"],
        now=NOW
    )

    assert result["decision"] == expected

    assert not result[
        "network_authorization_granted"
    ]

    assert not result["automatic_quarantine"]
