import sqlite3

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from gateway.trust.analytics import (
    build_report,
    current_view,
    decode_assessment,
    device_timeline
)

from gateway.trust.evidence import SecurityBinding

from gateway.trust.storage import TrustStorage


ROOT = Path(__file__).resolve().parents[2]

NOW = datetime(
    2026, 12, 28, 10, 0, 0,
    tzinfo=timezone.utc
)


@pytest.fixture
def environment():

    configuration = yaml.safe_load(
        (ROOT / "config/trust.yaml").read_text()
    )["trust"]

    binding = SecurityBinding(
        capture_session="zeek-session",
        suricata_session="suricata-session",
        model_version="1.0.0",
        model_manifest_sha256="a" * 64,
        risk_policy_version="1.0.0",
        algorithm_version="1.0.0"
    )

    evaluated_at = NOW - timedelta(seconds=5)

    identity = {
        "device_id": "IOT-001",
        "device_name": "IP Camera",
        "identity_state": "enrolled",
        "credential_state": "active",
        "revision": 3,
        "credential_fingerprint": "b" * 64,
        "last_verified_at": (
            int(evaluated_at.timestamp()) - 10
        )
    }

    assessment = {
        "device_id": "IOT-001",
        "trust_policy_version": "1.0.0",
        "evaluated_at": evaluated_at.isoformat(),
        "decision": "eligible",
        "assessment_status": "assessed",
        "authorization_eligible": True,
        "network_authorization_granted": False,
        "automatic_quarantine": False,
        "authentication_age_seconds": 10,
        "risk_age_seconds": 10,
        "incident_age_seconds": 5,
        "behavioral_trust_score": 100,
        "risk_score": 0,
        "identity_revision": 3,
        "credential_fingerprint": "b" * 64,
        "capture_session": binding.capture_session,
        "model_version": binding.model_version,
        "model_manifest_sha256": (
            binding.model_manifest_sha256
        ),
        "reasons": [
            "ALL_TRUST_POLICY_GATES_SATISFIED"
        ],
        "evidence_provenance": {
            "context_consistent": True,
            "suricata_session": (
                binding.suricata_session
            ),
            "algorithm_version": (
                binding.algorithm_version
            ),
            "risk_policy_version": (
                binding.risk_policy_version
            )
        }
    }

    return {
        "configuration": configuration,
        "binding": binding,
        "identity": identity,
        "assessment": assessment
    }


def view(environment):

    result = current_view(
        environment["assessment"],
        environment["identity"],
        environment["configuration"],
        environment["binding"],
        NOW
    )

    assert not result[
        "network_authorization_granted"
    ]

    assert not result["automatic_quarantine"]

    return result


def test_fresh_eligible_assessment(environment):

    result = view(environment)

    assert result["current_decision"] == "eligible"

    assert result["advisory_eligible"]

    assert result["record_status"] == "fresh"


def test_missing_assessment(environment):

    environment["assessment"] = None

    result = view(environment)

    assert result["current_decision"] == "unknown"

    assert not result["advisory_eligible"]


def test_stale_assessment(environment):

    environment["assessment"]["evaluated_at"] = (
        NOW - timedelta(seconds=26)
    ).isoformat()

    result = view(environment)

    assert result["current_decision"] == "unknown"

    assert result["last_recorded_decision"] == "eligible"


def test_future_assessment(environment):

    environment["assessment"]["evaluated_at"] = (
        NOW + timedelta(seconds=1)
    ).isoformat()

    assert view(environment)[
        "current_decision"
    ] == "unknown"


@pytest.mark.parametrize(
    "field,age,reason",
    [
        (
            "authentication_age_seconds",
            116,
            "AUTHENTICATION_EVIDENCE_EXPIRED"
        ),
        (
            "risk_age_seconds",
            41,
            "RISK_EVIDENCE_EXPIRED"
        ),
        (
            "incident_age_seconds",
            26,
            "INCIDENT_EVIDENCE_EXPIRED"
        )
    ]
)
def test_underlying_evidence_expiration(
    environment,
    field,
    age,
    reason
):

    environment["assessment"][field] = age

    result = view(environment)

    assert result["current_decision"] == "unknown"

    assert reason in result["reasons"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("identity_state", "revoked"),
        ("credential_state", "revoked"),
        ("revision", 4),
        ("credential_fingerprint", "c" * 64)
    ]
)
def test_identity_changes(
    environment,
    field,
    value
):

    environment["identity"][field] = value

    assert not view(environment)[
        "advisory_eligible"
    ]


def test_authentication_changed(environment):

    environment["identity"][
        "last_verified_at"
    ] += 1

    assert "AUTHENTICATION_CHANGED_SINCE_ASSESSMENT" in (
        view(environment)["reasons"]
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("capture_session", "new-capture"),
        ("suricata_session", "new-suricata"),
        ("model_version", "2.0.0"),
        ("model_manifest_sha256", "d" * 64),
        ("risk_policy_version", "2.0.0"),
        ("algorithm_version", "2.0.0")
    ]
)
def test_binding_changes(
    environment,
    field,
    value
):

    environment["binding"] = replace(
        environment["binding"],
        **{field: value}
    )

    result = view(environment)

    assert result["current_decision"] == "unknown"

    assert not result["advisory_eligible"]


def test_missing_runtime_binding(environment):

    environment["binding"] = None

    assert view(environment)[
        "current_decision"
    ] == "unknown"


def test_changed_trust_policy(environment):

    environment["configuration"][
        "policy_version"
    ] = "2.0.0"

    assert view(environment)[
        "current_decision"
    ] == "unknown"


def test_restricted_assessment(environment):

    environment["assessment"].update({
        "decision": "restricted",
        "authorization_eligible": False,
        "risk_score": 45,
        "behavioral_trust_score": 55
    })

    result = view(environment)

    assert result["current_decision"] == "restricted"

    assert not result["advisory_eligible"]


def test_denied_assessment(environment):

    environment["assessment"].update({
        "decision": "denied",
        "authorization_eligible": False,
        "assessment_status": "unavailable"
    })

    result = view(environment)

    assert result["current_decision"] == "denied"

    assert not result["advisory_eligible"]


def test_persisted_assessment_report(environment):

    connection = sqlite3.connect(":memory:")

    try:

        storage = TrustStorage(connection)

        storage.record(
            environment["assessment"]
        )

        report = build_report(
            connection,
            ["IOT-001"],
            {
                "IOT-001": environment["identity"]
            },
            environment["configuration"],
            environment["binding"],
            NOW
        )

        assert report[
            "current_decision_distribution"
        ] == {"eligible": 1}

        assert report["stored_assessments"] == 1

        assert report["stored_transitions"] == 1

    finally:

        connection.close()


def test_payload_fingerprint_mismatch(environment):

    connection = sqlite3.connect(":memory:")

    try:

        storage = TrustStorage(connection)

        storage.record(
            environment["assessment"]
        )

        connection.row_factory = sqlite3.Row

        row = dict(
            connection.execute("""
                SELECT *
                FROM trust_assessments
            """).fetchone()
        )

        row["assessment_id"] = "0" * 64

        with pytest.raises(ValueError):

            decode_assessment(row)

    finally:

        connection.close()


def test_assessment_timeline(environment):

    connection = sqlite3.connect(":memory:")

    try:

        storage = TrustStorage(connection)

        original = environment["assessment"]

        storage.record(original)

        updated = deepcopy(original)

        updated.update({
            "evaluated_at": NOW.isoformat(),
            "decision": "denied",
            "authorization_eligible": False
        })

        storage.record(updated)

        timeline = device_timeline(
            connection,
            "IOT-001"
        )

        assert len(timeline["history"]) == 2

        assert len(timeline["transitions"]) == 2

        assert timeline["history"][0][
            "assessment"
        ]["decision"] == "denied"

        assert timeline["history"][0][
            "integrity"
        ] == "consistent"

    finally:

        connection.close()


@pytest.mark.parametrize(
    "limit",
    [0, -1, 201, True]
)
def test_invalid_timeline_limit(limit):

    connection = sqlite3.connect(":memory:")

    try:

        with pytest.raises(ValueError):

            device_timeline(
                connection,
                "IOT-001",
                limit
            )

    finally:

        connection.close()
