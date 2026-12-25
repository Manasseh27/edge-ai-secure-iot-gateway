from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from gateway.trust.engine import TrustEngine


ROOT = Path(__file__).resolve().parents[2]

NOW = datetime(
    2026, 12, 25, 10, 0, 0,
    tzinfo=timezone.utc
)


@pytest.fixture
def configuration():

    return yaml.safe_load(
        (ROOT / "config/trust.yaml").read_text()
    )["trust"]


@pytest.fixture
def engine(configuration):

    return TrustEngine(configuration)


@pytest.fixture
def evidence():

    identity = {
        "device_id": "IOT-001",
        "identity_state": "enrolled",
        "revision": 3,
        "credential_state": "active",
        "credential_fingerprint": "a" * 64,
        "last_verified_at": int(NOW.timestamp()) - 10
    }

    risk = {
        "device_id": "IOT-001",
        "capture_session": "capture-session-1",
        "window_end": (
            NOW - timedelta(seconds=20)
        ).isoformat(),
        "evaluated_at": (
            NOW - timedelta(seconds=5)
        ).isoformat(),
        "model_version": "1.0.0",
        "model_manifest_sha256": "b" * 64,
        "policy_version": "1.0.0",
        "risk_score": 0,
        "assessment_status": "assessed",
        "containment_candidate": False
    }

    context = {
        "device_id": "IOT-001",
        "capture_session": "capture-session-1",
        "capture_validated": True,
        "model_version": "1.0.0",
        "model_manifest_sha256": "b" * 64,
        "risk_policy_version": "1.0.0",
        "incident_snapshot_at": (
            NOW - timedelta(seconds=3)
        ).isoformat(),
        "active_incident_ids": []
    }

    return identity, risk, context


def evaluate(engine, evidence):

    result = engine.evaluate(
        *evidence,
        now=NOW
    )

    assert result["network_authorization_granted"] is False

    assert result["automatic_quarantine"] is False

    return result


@pytest.mark.parametrize(
    "score,expected",
    [
        (0, "eligible"),
        (15, "eligible"),
        (30, "eligible"),
        (30.01, "restricted"),
        (45, "restricted"),
        (50, "restricted"),
        (50.01, "denied"),
        (70, "denied"),
        (85, "denied"),
        (100, "denied")
    ]
)
def test_risk_policy_boundaries(
    engine,
    evidence,
    score,
    expected
):

    evidence[1]["risk_score"] = score

    result = evaluate(engine, evidence)

    assert result["decision"] == expected

    assert result["authorization_eligible"] == (
        expected == "eligible"
    )

    assert result["behavioral_trust_score"] == (
        round(100 - score, 2)
    )


@pytest.mark.parametrize(
    "index,field,value,reason",
    [
        (
            0, "identity_state", "registered",
            "IDENTITY_NOT_ENROLLED"
        ),
        (
            0, "identity_state", "revoked",
            "IDENTITY_NOT_ENROLLED"
        ),
        (
            0, "credential_state", "pending",
            "CREDENTIAL_NOT_ACTIVE"
        ),
        (
            0, "credential_state", "revoked",
            "CREDENTIAL_NOT_ACTIVE"
        ),
        (
            0, "credential_fingerprint", "invalid",
            "CREDENTIAL_FINGERPRINT_INVALID"
        ),
        (
            0, "revision", True,
            "IDENTITY_REVISION_INVALID"
        ),
        (
            0, "last_verified_at", None,
            "AUTHENTICATION_UNAVAILABLE"
        ),
        (
            0, "last_verified_at", 1,
            "AUTHENTICATION_STALE_OR_INVALID"
        ),
        (
            0, "last_verified_at", int(NOW.timestamp()) + 1,
            "AUTHENTICATION_STALE_OR_INVALID"
        ),
        (
            2, "device_id", "IOT-005",
            "SECURITY_CONTEXT_DEVICE_MISMATCH"
        ),
        (
            2, "capture_validated", False,
            "CAPTURE_NOT_VALIDATED"
        ),
        (
            2, "capture_validated", 1,
            "CAPTURE_NOT_VALIDATED"
        ),
        (
            1, "device_id", "IOT-002",
            "RISK_DEVICE_MISMATCH"
        ),
        (
            1, "capture_session", "old-session",
            "RISK_BINDING_MISMATCH:capture_session"
        ),
        (
            1, "model_version", "2.0.0",
            "RISK_BINDING_MISMATCH:model_version"
        ),
        (
            1, "model_manifest_sha256", "c" * 64,
            "RISK_BINDING_MISMATCH:model_manifest_sha256"
        ),
        (
            1, "policy_version", "old-policy",
            "RISK_BINDING_MISMATCH:policy_version"
        ),
        (
            1, "assessment_status", "unavailable",
            "RISK_NOT_ASSESSED"
        ),
        (
            1, "window_end", "invalid",
            "RISK_WINDOW_STALE_OR_INVALID"
        ),
        (
            1, "evaluated_at", "invalid",
            "RISK_EVALUATION_STALE_OR_INVALID"
        ),
        (
            1, "containment_candidate", True,
            "CONTAINMENT_CANDIDATE"
        ),
        (
            1, "containment_candidate", "false",
            "CONTAINMENT_EVIDENCE_INVALID"
        ),
        (
            2, "active_incident_ids", ["INCIDENT-001"],
            "ACTIVE_SECURITY_INCIDENT"
        ),
        (
            2, "active_incident_ids", None,
            "INCIDENT_INTELLIGENCE_UNAVAILABLE"
        ),
        (
            2, "incident_snapshot_at", None,
            "INCIDENT_INTELLIGENCE_STALE_OR_INVALID"
        )
    ]
)
def test_mandatory_security_gates(
    engine,
    evidence,
    index,
    field,
    value,
    reason
):

    evidence[index][field] = value

    result = evaluate(engine, evidence)

    assert result["decision"] == "denied"

    assert not result["authorization_eligible"]

    assert reason in result["reasons"]


@pytest.mark.parametrize(
    "score",
    [
        None,
        True,
        "0",
        -1,
        101,
        float("nan"),
        float("inf")
    ]
)
def test_invalid_risk_scores(engine, evidence, score):

    evidence[1]["risk_score"] = score

    result = evaluate(engine, evidence)

    assert result["decision"] == "denied"

    assert result["behavioral_trust_score"] is None

    assert "RISK_SCORE_INVALID" in result["reasons"]


@pytest.mark.parametrize(
    "age,expected",
    [
        (119, "eligible"),
        (120, "eligible"),
        (121, "denied")
    ]
)
def test_authentication_freshness(
    engine,
    evidence,
    age,
    expected
):

    evidence[0]["last_verified_at"] = (
        int(NOW.timestamp()) - age
    )

    result = evaluate(engine, evidence)

    assert result["decision"] == expected


@pytest.mark.parametrize(
    "age,expected",
    [
        (44, "eligible"),
        (45, "eligible"),
        (46, "denied"),
        (-1, "denied")
    ]
)
def test_risk_freshness(
    engine,
    evidence,
    age,
    expected
):

    evidence[1]["window_end"] = (
        NOW - timedelta(seconds=age)
    ).isoformat()

    result = evaluate(engine, evidence)

    assert result["decision"] == expected


def test_stale_incident_snapshot(engine, evidence):

    evidence[2]["incident_snapshot_at"] = (
        NOW - timedelta(seconds=31)
    ).isoformat()

    result = evaluate(engine, evidence)

    assert result["decision"] == "denied"


def test_invalid_temporal_order(engine, evidence):

    evidence[1]["evaluated_at"] = (
        NOW - timedelta(seconds=25)
    ).isoformat()

    result = evaluate(engine, evidence)

    assert "RISK_TIMESTAMP_ORDER_INVALID" in result["reasons"]


def test_missing_risk(engine, evidence):

    identity, _, context = evidence

    result = evaluate(
        engine,
        (identity, None, context)
    )

    assert result["decision"] == "denied"


def test_missing_identity(engine, evidence):

    _, risk, context = evidence

    result = evaluate(
        engine,
        (None, risk, context)
    )

    assert "IDENTITY_UNKNOWN" in result["reasons"]


def test_missing_context(engine, evidence):

    identity, risk, _ = evidence

    result = evaluate(
        engine,
        (identity, risk, None)
    )

    assert result["decision"] == "denied"


def test_incident_deduplication(engine, evidence):

    evidence[2]["active_incident_ids"] = [
        "incident-b",
        "incident-a",
        "incident-b"
    ]

    result = evaluate(engine, evidence)

    assert result["active_incident_ids"] == [
        "incident-a",
        "incident-b"
    ]


def test_input_evidence_not_modified(engine, evidence):

    original = deepcopy(evidence)

    evaluate(engine, evidence)

    assert evidence == original


@pytest.mark.parametrize(
    "flag",
    [
        "automatic_authorization",
        "automatic_quarantine"
    ]
)
def test_automatic_enforcement_rejected(
    configuration,
    flag
):

    configuration["enforcement"][flag] = True

    with pytest.raises(ValueError):

        TrustEngine(configuration)


def test_invalid_threshold_order(configuration):

    configuration["thresholds"]["eligible_risk_max"] = 70

    with pytest.raises(ValueError):

        TrustEngine(configuration)


def test_invalid_freshness_policy(configuration):

    configuration["freshness"][
        "maximum_authentication_age_seconds"
    ] = 0

    with pytest.raises(ValueError):

        TrustEngine(configuration)
