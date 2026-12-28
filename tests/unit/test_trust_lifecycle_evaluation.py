from datetime import datetime, timedelta, timezone

import pytest

from simulation.scenarios.trust_lifecycle_evaluation import (
    matches_stage,
    stage_observation
)


NOW = datetime(
    2026, 12, 28, 16, 0, 0,
    tzinfo=timezone.utc
)

EVALUATED = NOW - timedelta(seconds=2)

STARTED = NOW - timedelta(seconds=20)


@pytest.fixture
def record():

    return {
        "assessment_id": "test-assessment",

        "assessment": {
            "device_id": "IOT-001",

            "evaluated_at": EVALUATED.isoformat(),

            "decision": "eligible",

            "assessment_status": "assessed",

            "authorization_eligible": True,

            "authentication_age_seconds": 10,

            "network_authorization_granted": False,

            "automatic_quarantine": False,

            "risk_score": 0,

            "reasons": [
                "ALL_TRUST_POLICY_GATES_SATISFIED"
            ],

            "evidence_provenance": {
                "context_consistent": True
            }
        }
    }


def matches(
    record,
    stage="eligible",
    verified_at=None
):

    if verified_at is None:

        verified_at = (
            int(EVALUATED.timestamp()) - 10
        )

    return matches_stage(
        record,
        verified_at,
        stage,
        120,
        25,
        STARTED,
        NOW
    )


def test_valid_eligible_stage(record):

    assert matches(record)


def test_wrong_authentication_timestamp(record):

    assert not matches(
        record,
        verified_at=1
    )


def test_previous_stage_assessment_rejected(record):

    record["assessment"]["evaluated_at"] = (
        NOW - timedelta(seconds=21)
    ).isoformat()

    assert not matches(record)


def test_future_assessment_rejected(record):

    record["assessment"]["evaluated_at"] = (
        NOW + timedelta(seconds=1)
    ).isoformat()

    assert not matches(record)


def test_expired_eligible_evidence_rejected(record):

    record["assessment"][
        "authentication_age_seconds"
    ] = 119

    assert not matches(
        record,
        verified_at=(
            int(EVALUATED.timestamp()) - 119
        )
    )


@pytest.mark.parametrize(
    "field",
    [
        "network_authorization_granted",
        "automatic_quarantine"
    ]
)
def test_enforcement_state_rejected(
    record,
    field
):

    record["assessment"][field] = True

    assert not matches(record)


def test_inconsistent_context_rejected(record):

    record["assessment"][
        "evidence_provenance"
    ]["context_consistent"] = False

    assert not matches(record)


def test_genuine_expiration_verified(record):

    record["assessment"].update({
        "decision": "denied",

        "assessment_status": "unavailable",

        "authorization_eligible": False,

        "authentication_age_seconds": 125,

        "risk_score": None,

        "reasons": [
            "AUTHENTICATION_STALE_OR_INVALID"
        ]
    })

    assert matches(
        record,
        stage="expired",
        verified_at=(
            int(EVALUATED.timestamp()) - 125
        )
    )


def test_unrelated_denial_not_expiry(record):

    record["assessment"].update({
        "decision": "denied",

        "authorization_eligible": False,

        "authentication_age_seconds": 125,

        "reasons": [
            "ACTIVE_SECURITY_INCIDENT"
        ]
    })

    assert not matches(
        record,
        stage="expired",
        verified_at=(
            int(EVALUATED.timestamp()) - 125
        )
    )


def test_observed_authentication_latency(record):

    observation = stage_observation(
        record,
        int(EVALUATED.timestamp()) - 10,
        "eligible",
        120
    )

    assert observation["latency_seconds"] == 10


def test_observed_expiration_latency(record):

    observation = stage_observation(
        record,
        int(EVALUATED.timestamp()) - 125,
        "expired",
        120
    )

    assert observation["latency_seconds"] == 5
