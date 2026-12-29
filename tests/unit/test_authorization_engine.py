from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from gateway.authorization.engine import (
    AuthorizationEngine
)

from gateway.authorization.policy import (
    ROOT,
    load_policy
)


NOW = datetime(
    2026, 12, 29, 10, 0, 0,
    tzinfo=timezone.utc
)


def timestamp(seconds_ago=0):

    return (
        NOW - timedelta(seconds=seconds_ago)
    ).isoformat()


@pytest.fixture
def configuration():

    return yaml.safe_load(
        (ROOT / "config/trust.yaml").read_text()
    )["trust"]


@pytest.fixture
def policy():

    return load_policy()


@pytest.fixture
def engine(policy, configuration):

    return AuthorizationEngine(
        policy,
        configuration
    )


@pytest.fixture
def evidence(policy):

    result = {}

    for endpoint in policy.endpoints:

        device_id = endpoint.device_id

        result[device_id] = {

            "identity": {

                "device_id": device_id,

                "ip_address": endpoint.ip_address,

                "identity_state": "enrolled",

                "credential_state": "active",

                "revision": 3,

                "credential_fingerprint": "a" * 64,

                "last_verified_at":
                    int(NOW.timestamp()) - 10
            },

            "risk": {

                "device_id": device_id,

                "capture_session": "zeek-session",

                "model_version": "1.0.0",

                "model_manifest_sha256": "b" * 64,

                "policy_version": "1.0.0",

                "assessment_status": "assessed",

                "window_end": timestamp(20),

                "evaluated_at": timestamp(5),

                "risk_score": 0.0,

                "containment_candidate": False
            },

            "context": {

                "device_id": device_id,

                "capture_validated": True,

                "capture_session": "zeek-session",

                "model_version": "1.0.0",

                "model_manifest_sha256": "b" * 64,

                "risk_policy_version": "1.0.0",

                "incident_snapshot_at": timestamp(2),

                "active_incident_ids": []
            }
        }

    return result


def evaluate(engine, evidence, now=NOW):

    return engine.evaluate(
        "IOT-001",
        "10.10.10.11",
        "10.10.10.15",
        "udp",
        5000,
        evidence=evidence,
        now=now
    )


def assert_denied(result):

    assert result["decision"] == "deny"

    assert result["permit_proposed"] is False

    assert result["network_authorization_granted"] is False

    assert result["automatic_quarantine"] is False


@pytest.mark.parametrize(
    "device,source,protocol,port",
    [
        ("IOT-001", "10.10.10.11", "udp", 5000),
        ("IOT-002", "10.10.10.12", "tcp", 8080),
        ("IOT-003", "10.10.10.13", "tcp", 8080),
        ("IOT-004", "10.10.10.14", "tcp", 8080)
    ]
)
def test_legitimate_authorization(
    engine,
    evidence,
    device,
    source,
    protocol,
    port
):

    result = engine.evaluate(
        device,
        source,
        "10.10.10.15",
        protocol,
        port,
        evidence=evidence,
        now=NOW
    )

    assert result["decision"] == "permit_proposal"

    assert result["permit_proposed"] is True

    assert result["assessment_status"] == "assessed"

    assert result["network_authorization_granted"] is False

    assert result["automatic_quarantine"] is False

    assert len(result["endpoint_assessments"]) == 2

    assert result["security_binding"] is not None


@pytest.mark.parametrize(
    "source,source_ip,destination,protocol,port",
    [
        ("IOT-001", "10.10.10.11", "10.10.10.15", "tcp", 445),
        ("IOT-001", "10.10.10.11", "10.10.10.12", "udp", 5000),
        ("IOT-001", "10.10.10.12", "10.10.10.15", "udp", 5000),
        ("IOT-999", "10.10.10.99", "10.10.10.15", "tcp", 8080),
        ("IOT-001", "10.10.10.11", "8.8.8.8", "udp", 5000),
        ("IOT-005", "10.10.10.15", "10.10.10.11", "tcp", 8080)
    ]
)
def test_trust_cannot_override_communication_policy(
    engine,
    evidence,
    source,
    source_ip,
    destination,
    protocol,
    port
):

    result = engine.evaluate(
        source,
        source_ip,
        destination,
        protocol,
        port,
        evidence=evidence,
        now=NOW
    )

    assert_denied(result)

    assert not result["communication_policy_matched"]

    assert result["endpoint_assessments"] == {}


@pytest.mark.parametrize(
    "device",
    ["IOT-001", "IOT-005"]
)
@pytest.mark.parametrize(
    "field,value",
    [
        ("identity_state", "registered"),
        ("credential_state", "revoked"),
        ("credential_state", "pending"),
        ("revision", 0),
        ("revision", True),
        ("credential_fingerprint", "invalid"),
        ("credential_fingerprint", None),
        ("device_id", "IOT-002"),
        ("ip_address", "10.10.10.99"),
        ("last_verified_at", None),
        ("last_verified_at", True),
        ("last_verified_at", 0)
    ]
)
def test_invalid_endpoint_identity(
    engine,
    evidence,
    device,
    field,
    value
):

    evidence[device]["identity"][field] = value

    assert_denied(
        evaluate(engine, evidence)
    )


@pytest.mark.parametrize(
    "device",
    ["IOT-001", "IOT-005"]
)
def test_expired_authentication(
    engine,
    evidence,
    device
):

    evidence[device]["identity"]["last_verified_at"] = (
        int(NOW.timestamp()) - 121
    )

    assert_denied(
        evaluate(engine, evidence)
    )


@pytest.mark.parametrize(
    "device",
    ["IOT-001", "IOT-005"]
)
def test_future_authentication(
    engine,
    evidence,
    device
):

    evidence[device]["identity"]["last_verified_at"] = (
        int(NOW.timestamp()) + 1
    )

    assert_denied(
        evaluate(engine, evidence)
    )


@pytest.mark.parametrize(
    "device",
    ["IOT-001", "IOT-005"]
)
@pytest.mark.parametrize(
    "score",
    [
        30.01,
        40,
        50,
        70,
        100,
        -1,
        101,
        True,
        None,
        float("nan"),
        float("inf")
    ]
)
def test_risk_based_denial(
    engine,
    evidence,
    device,
    score
):

    evidence[device]["risk"]["risk_score"] = score

    assert_denied(
        evaluate(engine, evidence)
    )


@pytest.mark.parametrize(
    "score",
    [0, 15, 29.99, 30]
)
def test_eligible_risk_boundary(
    engine,
    evidence,
    score
):

    evidence["IOT-001"]["risk"]["risk_score"] = score

    result = evaluate(engine, evidence)

    assert result["permit_proposed"]


@pytest.mark.parametrize(
    "device",
    ["IOT-001", "IOT-005"]
)
@pytest.mark.parametrize(
    "field,value",
    [
        ("assessment_status", "unavailable"),
        ("device_id", "IOT-002"),
        ("capture_session", "different-session"),
        ("model_version", "2.0.0"),
        ("model_manifest_sha256", "c" * 64),
        ("policy_version", "2.0.0"),
        ("window_end", timestamp(46)),
        ("window_end", timestamp(-1)),
        ("evaluated_at", timestamp(46)),
        ("evaluated_at", timestamp(25)),
        ("containment_candidate", True),
        ("containment_candidate", 0)
    ]
)
def test_invalid_risk_evidence(
    engine,
    evidence,
    device,
    field,
    value
):

    evidence[device]["risk"][field] = value

    assert_denied(
        evaluate(engine, evidence)
    )


@pytest.mark.parametrize(
    "device",
    ["IOT-001", "IOT-005"]
)
@pytest.mark.parametrize(
    "field,value",
    [
        ("device_id", "IOT-002"),
        ("capture_validated", False),
        ("capture_validated", 1),
        ("active_incident_ids", ["INC-001"]),
        ("active_incident_ids", None),
        ("incident_snapshot_at", timestamp(31)),
        ("incident_snapshot_at", timestamp(-1)),
        ("incident_snapshot_at", "invalid")
    ]
)
def test_invalid_incident_or_capture_context(
    engine,
    evidence,
    device,
    field,
    value
):

    evidence[device]["context"][field] = value

    assert_denied(
        evaluate(engine, evidence)
    )


@pytest.mark.parametrize(
    "context_field,risk_field,value",
    [
        (
            "capture_session",
            "capture_session",
            "different-session"
        ),
        (
            "model_version",
            "model_version",
            "2.0.0"
        ),
        (
            "model_manifest_sha256",
            "model_manifest_sha256",
            "c" * 64
        ),
        (
            "risk_policy_version",
            "policy_version",
            "2.0.0"
        ),
        (
            "incident_snapshot_at",
            None,
            timestamp(3)
        )
    ]
)
def test_cross_endpoint_context_mismatch(
    engine,
    evidence,
    context_field,
    risk_field,
    value
):

    evidence["IOT-005"]["context"][context_field] = value

    if risk_field is not None:

        evidence["IOT-005"]["risk"][risk_field] = value

    result = evaluate(engine, evidence)

    assert_denied(result)

    assert result["reasons"] == [
        f"ENDPOINT_SECURITY_CONTEXT_MISMATCH:{context_field}"
    ]


@pytest.mark.parametrize(
    "device",
    ["IOT-001", "IOT-005"]
)
@pytest.mark.parametrize(
    "section",
    ["identity", "risk", "context"]
)
def test_missing_endpoint_evidence(
    engine,
    evidence,
    device,
    section
):

    evidence[device].pop(section)

    assert_denied(
        evaluate(engine, evidence)
    )


@pytest.mark.parametrize(
    "device",
    ["IOT-001", "IOT-005"]
)
def test_missing_endpoint(
    engine,
    evidence,
    device
):

    evidence.pop(device)

    assert_denied(
        evaluate(engine, evidence)
    )


@pytest.mark.parametrize(
    "missing",
    [None, {}, [], "invalid"]
)
def test_evidence_unavailable(engine, missing):

    assert_denied(
        evaluate(engine, missing)
    )


def test_old_evidence_is_not_reused(
    engine,
    evidence
):

    assert evaluate(
        engine,
        evidence
    )["permit_proposed"]

    later = NOW + timedelta(seconds=60)

    assert_denied(
        evaluate(engine, evidence, now=later)
    )


def test_evaluation_does_not_mutate_evidence(
    engine,
    evidence
):

    original = deepcopy(evidence)

    evaluate(engine, evidence)

    assert evidence == original


def test_policy_fingerprint_bound_to_result(
    engine,
    policy,
    evidence
):

    result = evaluate(engine, evidence)

    assert result["authorization_policy_sha256"] == (
        policy.policy_sha256
    )

    assert result["rule_id"] == "AUTHZ-001"


def test_naive_timestamp_rejected(engine, evidence):

    with pytest.raises(ValueError):

        evaluate(
            engine,
            evidence,
            now=NOW.replace(tzinfo=None)
        )


def test_invalid_policy_object(configuration):

    with pytest.raises(ValueError):

        AuthorizationEngine(
            {},
            configuration
        )


def test_explainable_risk_denial(
    engine,
    evidence
):

    evidence["IOT-001"]["risk"]["risk_score"] = 45

    result = evaluate(engine, evidence)

    assert_denied(result)

    assert result["reasons"] == [
        "SOURCE_TRUST_NOT_ELIGIBLE"
    ]

    assert result["endpoint_assessments"]["source"][
        "decision"
    ] == "restricted"

    assert "ELEVATED_BEHAVIORAL_RISK" in (
        result["endpoint_assessments"]["source"]["reasons"]
    )


def test_destination_incident_denial(
    engine,
    evidence
):

    evidence["IOT-005"]["context"]["active_incident_ids"] = [
        "INC-001"
    ]

    result = evaluate(engine, evidence)

    assert_denied(result)

    assert "ACTIVE_SECURITY_INCIDENT" in (
        result["endpoint_assessments"]["destination"]["reasons"]
    )
