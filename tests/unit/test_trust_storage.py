import sqlite3

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from gateway.trust.storage import (
    TrustStorage,
    TrustConflictError,
    decision_fingerprint
)


NOW = datetime(
    2026, 12, 25, 10, 0, 0,
    tzinfo=timezone.utc
)


def assessment(
    offset=0,
    decision="eligible",
    status="assessed",
    policy="1.0.0",
    device="IOT-001"
):

    return {
        "device_id": device,
        "trust_policy_version": policy,
        "evaluated_at": (
            NOW + timedelta(seconds=offset)
        ).isoformat(),
        "decision": decision,
        "assessment_status": status,
        "authorization_eligible": (
            decision == "eligible"
        ),
        "network_authorization_granted": False,
        "automatic_quarantine": False,
        "reasons": ["TEST_SECURITY_EVIDENCE"]
    }


@pytest.fixture
def environment():

    connection = sqlite3.connect(":memory:")

    store = TrustStorage(connection)

    try:

        yield connection, store

    finally:

        connection.close()


def test_initial_assessment(environment):

    _, store = environment

    result = store.record(assessment())

    assert result["inserted"]

    assert result["transition_created"]

    assert len(result["assessment_id"]) == 64

    assert store.latest("IOT-001")[
        "assessment"
    ]["decision"] == "eligible"


def test_duplicate_assessment(environment):

    _, store = environment

    first = store.record(assessment())

    second = store.record(assessment())

    assert not second["inserted"]

    assert second["duplicate"]

    assert not second["transition_created"]

    assert first["assessment_id"] == second[
        "assessment_id"
    ]

    assert len(store.history("IOT-001")) == 1


def test_repeated_state_no_transition(environment):

    _, store = environment

    store.record(assessment())

    result = store.record(assessment(offset=5))

    assert result["inserted"]

    assert not result["transition_created"]

    assert len(store.history("IOT-001")) == 2

    assert len(store.transitions("IOT-001")) == 1


def test_complete_trust_lifecycle(environment):

    _, store = environment

    for offset, decision in enumerate([
        "eligible",
        "restricted",
        "denied",
        "eligible"
    ]):

        store.record(
            assessment(
                offset=offset * 5,
                decision=decision
            )
        )

    transitions = store.transitions("IOT-001")

    assert len(transitions) == 4

    assert transitions[0]["previous_decision"] == "denied"

    assert transitions[0]["current_decision"] == "eligible"

    assert transitions[-1]["previous_decision"] is None


def test_policy_change_creates_transition(environment):

    _, store = environment

    store.record(assessment())

    result = store.record(
        assessment(
            offset=5,
            policy="2.0.0"
        )
    )

    assert result["transition_created"]


def test_assessment_status_transition(environment):

    _, store = environment

    store.record(
        assessment(
            decision="denied",
            status="unavailable"
        )
    )

    result = store.record(
        assessment(
            offset=5,
            decision="denied",
            status="assessed"
        )
    )

    assert result["transition_created"]


def test_out_of_order_assessment(environment):

    _, store = environment

    store.record(assessment(offset=10))

    with pytest.raises(TrustConflictError):

        store.record(assessment(offset=5))

    assert len(store.history("IOT-001")) == 1


def test_conflicting_timestamp(environment):

    _, store = environment

    store.record(assessment())

    with pytest.raises(TrustConflictError):

        store.record(
            assessment(decision="denied")
        )

    assert store.latest("IOT-001")[
        "assessment"
    ]["decision"] == "eligible"


def test_historical_duplicate_is_idempotent(environment):

    _, store = environment

    first = assessment()

    store.record(first)

    store.record(
        assessment(
            offset=5,
            decision="denied"
        )
    )

    result = store.record(first)

    assert result["duplicate"]

    assert len(store.history("IOT-001")) == 2


def test_device_isolation(environment):

    _, store = environment

    store.record(
        assessment(device="IOT-001")
    )

    store.record(
        assessment(
            decision="denied",
            device="IOT-002"
        )
    )

    assert store.latest("IOT-001")[
        "assessment"
    ]["decision"] == "eligible"

    assert store.latest("IOT-002")[
        "assessment"
    ]["decision"] == "denied"


@pytest.mark.parametrize(
    "field,value",
    [
        ("decision", "trusted"),
        ("device_id", None),
        ("trust_policy_version", ""),
        ("authorization_eligible", False),
        ("network_authorization_granted", True),
        ("automatic_quarantine", True),
        ("assessment_status", "unavailable"),
        ("evaluated_at", "invalid"),
        ("reasons", []),
        ("reasons", [123])
    ]
)
def test_invalid_assessment(
    environment,
    field,
    value
):

    _, store = environment

    data = assessment()

    data[field] = value

    with pytest.raises(ValueError):

        store.record(data)

    assert store.latest("IOT-001") is None


def test_nonfinite_payload_rejected(environment):

    _, store = environment

    data = assessment()

    data["risk_score"] = float("nan")

    with pytest.raises(ValueError):

        store.record(data)


def test_fingerprint_deterministic():

    original = assessment()

    reordered = dict(
        reversed(list(original.items()))
    )

    assert decision_fingerprint(original) == (
        decision_fingerprint(reordered)
    )


def test_fingerprint_detects_payload_change():

    original = assessment()

    modified = deepcopy(original)

    modified["reasons"].append("MODIFIED")

    assert decision_fingerprint(original) != (
        decision_fingerprint(modified)
    )


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE trust_assessments SET decision = 'denied'",
        "DELETE FROM trust_assessments",
        "UPDATE trust_transitions SET current_decision = 'denied'",
        "DELETE FROM trust_transitions"
    ]
)
def test_append_only_protection(
    environment,
    statement
):

    connection, store = environment

    store.record(assessment())

    with pytest.raises(sqlite3.IntegrityError):

        with connection:

            connection.execute(statement)

    assert len(store.history("IOT-001")) == 1

    assert len(store.transitions("IOT-001")) == 1


def test_atomic_transition_failure(environment):

    connection, store = environment

    connection.executescript("""
        CREATE TRIGGER reject_test_transition

        BEFORE INSERT ON trust_transitions

        BEGIN

            SELECT RAISE(
                ABORT,
                'Simulated transition failure'
            );

        END;
    """)

    with pytest.raises(sqlite3.IntegrityError):

        store.record(assessment())

    assert store.latest("IOT-001") is None

    assert store.transitions("IOT-001") == []


def test_restart_safe_persistence(tmp_path):

    database = tmp_path / "trust.db"

    with sqlite3.connect(database) as connection:

        store = TrustStorage(connection)

        store.record(assessment())

    connection.close()

    connection = sqlite3.connect(database)

    try:

        store = TrustStorage(connection)

        result = store.record(
            assessment(
                offset=5,
                decision="restricted"
            )
        )

        assert result["transition_created"]

        transitions = store.transitions("IOT-001")

        assert transitions[0][
            "previous_decision"
        ] == "eligible"

    finally:

        connection.close()


@pytest.mark.parametrize(
    "limit",
    [0, -1, 1001, True, "10"]
)
def test_invalid_history_limit(environment, limit):

    _, store = environment

    with pytest.raises(ValueError):

        store.history("IOT-001", limit=limit)

    with pytest.raises(ValueError):

        store.transitions("IOT-001", limit=limit)


def test_empty_device_history(environment):

    _, store = environment

    assert store.latest("UNKNOWN") is None

    assert store.history("UNKNOWN") == []

    assert store.transitions("UNKNOWN") == []
