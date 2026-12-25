import sqlite3

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from gateway.trust.engine import TrustEngine

from gateway.trust.evidence import (
    EvidenceError,
    SecurityBinding
)

from gateway.trust.processor import TrustProcessor

from gateway.trust.storage import (
    TrustStorage,
    TrustConflictError
)


ROOT = Path(__file__).resolve().parents[2]

NOW = datetime(
    2026, 12, 25, 10, 0, 0,
    tzinfo=timezone.utc
)

DEVICES = (
    "IOT-001",
    "IOT-002",
    "IOT-003",
    "IOT-004",
    "IOT-005"
)


@pytest.fixture
def environment():

    configuration = yaml.safe_load(
        (ROOT / "config/trust.yaml").read_text()
    )["trust"]

    engine = TrustEngine(configuration)

    connection = sqlite3.connect(":memory:")

    storage = TrustStorage(connection)

    binding = SecurityBinding(
        capture_session="zeek-session",
        suricata_session="suricata-session",
        model_version="1.0.0",
        model_manifest_sha256="a" * 64,
        risk_policy_version="1.0.0",
        algorithm_version="1.0.0"
    )

    identity = {
        "credentials": [
            {
                "device_id": device_id,
                "identity_state": "enrolled",
                "credential_state": "active",
                "revision": 3,
                "credential_fingerprint": "b" * 64,
                "last_verified_at": (
                    int(NOW.timestamp()) - 10
                )
            }

            for device_id in DEVICES
        ]
    }

    timestamp = (
        NOW - timedelta(seconds=5)
    ).isoformat()

    evidence = {}

    for device_id in DEVICES:

        evidence[device_id] = {

            "risk": {
                "device_id": device_id,
                "capture_session": binding.capture_session,
                "window_end": timestamp,
                "evaluated_at": timestamp,
                "model_version": binding.model_version,
                "model_manifest_sha256": (
                    binding.model_manifest_sha256
                ),
                "policy_version": binding.risk_policy_version,
                "risk_score": 5,
                "assessment_status": "assessed",
                "containment_candidate": False
            },

            "context": {
                "device_id": device_id,
                "capture_session": binding.capture_session,
                "suricata_session": binding.suricata_session,
                "capture_validated": True,
                "model_version": binding.model_version,
                "model_manifest_sha256": (
                    binding.model_manifest_sha256
                ),
                "risk_policy_version": (
                    binding.risk_policy_version
                ),
                "algorithm_version": (
                    binding.algorithm_version
                ),
                "incident_snapshot_id": "snapshot-001",
                "incident_snapshot_at": timestamp,
                "active_incident_ids": []
            },

            "diagnostics": []
        }

    identity_reader = Mock(
        return_value=identity
    )

    binding_reader = Mock(
        return_value=binding
    )

    evidence_reader = Mock(
        return_value=evidence
    )

    processor = TrustProcessor(
        engine,
        storage,
        DEVICES,
        identity_reader,
        binding_reader,
        evidence_reader,
        clock=lambda: NOW
    )

    try:

        yield {
            "connection": connection,
            "storage": storage,
            "processor": processor,
            "binding": binding,
            "identity": identity,
            "evidence": evidence,
            "identity_reader": identity_reader,
            "binding_reader": binding_reader,
            "evidence_reader": evidence_reader
        }

    finally:

        connection.close()


def run(environment):

    report = environment[
        "processor"
    ].run_cycle()

    assert not report[
        "network_authorization_granted"
    ]

    assert not report[
        "automatic_quarantine"
    ]

    return report


def get_device(report, device_id):

    return next(
        item
        for item in report["assessments"]
        if item["device_id"] == device_id
    )


def test_complete_assessment_cycle(environment):

    report = run(environment)

    assert report["devices_assessed"] == 5

    assert report["assessments_inserted"] == 5

    assert report["transitions_created"] == 5

    assert report["decision_distribution"] == {
        "eligible": 5
    }


def test_per_device_risk_isolation(environment):

    environment["evidence"]["IOT-002"][
        "risk"
    ]["risk_score"] = 90

    report = run(environment)

    assert report["decision_distribution"] == {
        "eligible": 4,
        "denied": 1
    }

    assert get_device(
        report,
        "IOT-002"
    )["decision"] == "denied"


def test_active_incident_overrides_risk(environment):

    environment["evidence"]["IOT-003"][
        "context"
    ]["active_incident_ids"] = ["INC-001"]

    report = run(environment)

    result = get_device(
        report,
        "IOT-003"
    )

    assert result["decision"] == "denied"

    assert "ACTIVE_SECURITY_INCIDENT" in result["reasons"]


def test_identity_source_failure(environment):

    environment["identity_reader"].side_effect = (
        OSError("Identity database unavailable")
    )

    report = run(environment)

    assert report["decision_distribution"] == {
        "denied": 5
    }

    assert report["assessments_inserted"] == 5


def test_binding_source_failure(environment):

    environment["binding_reader"].side_effect = (
        EvidenceError("Sensor unavailable")
    )

    report = run(environment)

    assert report["decision_distribution"] == {
        "denied": 5
    }


def test_evidence_source_failure(environment):

    environment["evidence_reader"].side_effect = (
        sqlite3.OperationalError("Database unavailable")
    )

    report = run(environment)

    assert report["decision_distribution"] == {
        "denied": 5
    }


def test_capture_session_changes(environment):

    binding = environment["binding"]

    environment["binding_reader"].side_effect = [
        binding,
        replace(
            binding,
            capture_session="new-session"
        )
    ]

    report = run(environment)

    assert report["decision_distribution"] == {
        "denied": 5
    }

    assert (
        "SECURITY_BINDING_CHANGED_DURING_ASSESSMENT"
        in report["source_errors"]
    )


def test_identity_revision_changes(environment):

    original = environment["identity"]

    modified = deepcopy(original)

    modified["credentials"][0]["revision"] = 4

    environment["identity_reader"].side_effect = [
        original,
        modified
    ]

    report = run(environment)

    result = get_device(
        report,
        "IOT-001"
    )

    assert result["decision"] == "denied"

    assert report["decision_distribution"] == {
        "denied": 1,
        "eligible": 4
    }


def test_revoked_credential_mid_cycle(environment):

    original = environment["identity"]

    modified = deepcopy(original)

    modified["credentials"][0][
        "identity_state"
    ] = "revoked"

    modified["credentials"][0]["revision"] = 4

    environment["identity_reader"].side_effect = [
        original,
        modified
    ]

    report = run(environment)

    assert get_device(
        report,
        "IOT-001"
    )["decision"] == "denied"


def test_missing_identity(environment):

    environment["identity"][
        "credentials"
    ].pop()

    report = run(environment)

    result = get_device(
        report,
        "IOT-005"
    )

    assert result["decision"] == "denied"

    assert "DEVICE_IDENTITY_UNAVAILABLE" in result["reasons"]


def test_missing_device_evidence(environment):

    del environment["evidence"]["IOT-004"]

    report = run(environment)

    assert get_device(
        report,
        "IOT-004"
    )["decision"] == "denied"


def test_context_suricata_mismatch(environment):

    environment["evidence"]["IOT-001"][
        "context"
    ]["suricata_session"] = "incorrect-session"

    report = run(environment)

    result = get_device(
        report,
        "IOT-001"
    )

    assert result["decision"] == "denied"

    assert (
        "DEVICE_SECURITY_CONTEXT_MISMATCH"
        in result["reasons"]
    )


def test_provenance_preserved(environment):

    report = run(environment)

    result = get_device(
        report,
        "IOT-001"
    )

    provenance = result["evidence_provenance"]

    assert provenance["context_consistent"]

    assert provenance[
        "incident_snapshot_id"
    ] == "snapshot-001"


def test_restart_safe_duplicate_cycle(environment):

    first = run(environment)

    second = run(environment)

    assert first["assessments_inserted"] == 5

    assert second["assessments_inserted"] == 0

    assert second["transitions_created"] == 0


def test_atomic_batch_rollback(environment):

    connection = environment["connection"]

    connection.executescript("""
        CREATE TRIGGER reject_test_device

        BEFORE INSERT ON trust_assessments

        WHEN NEW.device_id = 'IOT-003'

        BEGIN

            SELECT RAISE(
                ABORT,
                'Simulated persistence failure'
            );

        END;
    """)

    with pytest.raises(sqlite3.IntegrityError):

        run(environment)

    for device_id in DEVICES:

        assert environment["storage"].latest(
            device_id
        ) is None


def test_cycle_conflict_rolls_back(environment):

    storage = environment["storage"]

    processor = environment["processor"]

    processor.run_cycle()

    environment["evidence"]["IOT-003"][
        "risk"
    ]["risk_score"] = 95

    with pytest.raises(TrustConflictError):

        processor.run_cycle()

    for device_id in DEVICES:

        assert len(
            storage.history(device_id)
        ) == 1

        assert storage.latest(device_id)[
            "assessment"
        ]["decision"] == "eligible"


def test_identity_recheck_failure(environment):

    environment["identity_reader"].side_effect = [
        environment["identity"],
        OSError("Identity recheck failed")
    ]

    report = run(environment)

    assert report["decision_distribution"] == {
        "denied": 5
    }


def test_binding_recheck_failure(environment):

    environment["binding_reader"].side_effect = [
        environment["binding"],
        EvidenceError("Binding recheck failed")
    ]

    report = run(environment)

    assert report["decision_distribution"] == {
        "denied": 5
    }
