import sqlite3

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from intelligence.cdcac.incidents import (
    IncidentStore,
    IncidentConflictError,
    severity
)

from intelligence.cdcac.processor import CorrelationProcessor

from intelligence.cdcac.schema import (
    RiskObservation,
    CommunicationEvidence
)

from intelligence.cdcac.storage import CorrelationStorage


BASE = datetime(
    2026, 12, 21, 12, 0,
    tzinfo=timezone.utc
)


IDENTITY = {
    "model_version": "1.0.0",
    "model_manifest_sha256": "a" * 64,
    "policy_version": "1.0.0"
}


def timestamp(offset):

    return (
        BASE + timedelta(seconds=offset)
    ).isoformat().replace("+00:00", "Z")


@pytest.fixture
def environment():

    root = Path(__file__).resolve().parents[2]

    config = yaml.safe_load(
        (root / "config/cdcac.yaml").read_text()
    )["cdcac"]

    connection = sqlite3.connect(":memory:")

    connection.execute("PRAGMA foreign_keys = ON")

    storage = CorrelationStorage(connection)

    incidents = IncidentStore(
        connection,
        episode_gap_seconds=90
    )

    processor = CorrelationProcessor(config)

    yield connection, storage, incidents, processor

    connection.close()


def make_batch(
    processor,
    offset=0,
    suffix="1",
    session="zeek-test"
):

    observations = [
        RiskObservation(
            f"obs-{suffix}-1",
            "IOT-005",
            timestamp(offset),
            80.0,
            session
        ),
        RiskObservation(
            f"obs-{suffix}-2",
            "IOT-001",
            timestamp(offset + 10),
            80.0,
            session
        ),
        RiskObservation(
            f"obs-{suffix}-3",
            "IOT-003",
            timestamp(offset + 20),
            80.0,
            session
        )
    ]

    communications = [
        CommunicationEvidence(
            f"flow-{suffix}-1",
            "IOT-001",
            "IOT-005",
            timestamp(offset + 5),
            "tcp",
            session,
            True
        ),
        CommunicationEvidence(
            f"flow-{suffix}-2",
            "IOT-003",
            "IOT-001",
            timestamp(offset + 15),
            "tcp",
            session,
            True
        )
    ]

    evidence = {
        "status": "available",
        "observations": observations,
        "communications": communications,
        "provenance": {
            f"flow-{suffix}-1": [f"alert-{suffix}-1"],
            f"flow-{suffix}-2": [f"alert-{suffix}-2"]
        }
    }

    snapshot = processor.process(
        evidence,
        session,
        "suricata-test",
        BASE + timedelta(seconds=offset + 25)
    )

    return snapshot, evidence


def ingest(environment, offset=0, suffix="1", session="zeek-test"):

    connection, storage, incidents, processor = environment

    snapshot, evidence = make_batch(
        processor,
        offset,
        suffix,
        session
    )

    with connection:

        connection.execute("BEGIN IMMEDIATE")

        storage.insert(snapshot)

        result = incidents.ingest_snapshot(
            snapshot,
            evidence,
            IDENTITY
        )

    return result


def count(connection, table):

    return connection.execute(
        f"SELECT COUNT(*) FROM {table}"
    ).fetchone()[0]


def test_incident_created(environment):

    connection, _, _, _ = environment

    assert ingest(environment)["created"] == 1

    assert count(connection, "security_incidents") == 1
    assert count(connection, "incident_candidates") == 1
    assert count(connection, "incident_audit_log") == 1


def test_identical_candidate_deduplicated(environment):

    connection, _, _, _ = environment

    ingest(environment)

    assert ingest(environment)["duplicate"] == 1

    assert count(connection, "security_incidents") == 1
    assert count(connection, "incident_candidates") == 1
    assert count(connection, "incident_audit_log") == 1


def test_related_candidate_consolidated(environment):

    connection, _, _, _ = environment

    ingest(environment)

    assert ingest(
        environment,
        offset=30,
        suffix="2"
    )["consolidated"] == 1

    assert count(connection, "security_incidents") == 1
    assert count(connection, "incident_candidates") == 2

    row = connection.execute("""
        SELECT candidate_count, revision
        FROM security_incidents
    """).fetchone()

    assert row == (2, 2)


def test_separate_temporal_episode(environment):

    connection, _, _, _ = environment

    ingest(environment)

    assert ingest(
        environment,
        offset=200,
        suffix="2"
    )["created"] == 1

    assert count(connection, "security_incidents") == 2


def test_capture_session_isolation(environment):

    connection, _, _, _ = environment

    ingest(environment)

    assert ingest(
        environment,
        suffix="2",
        session="different-session"
    )["created"] == 1

    assert count(connection, "security_incidents") == 2


def test_incident_lifecycle(environment):

    connection, _, incidents, _ = environment

    ingest(environment)

    incident_id = connection.execute("""
        SELECT incident_id FROM security_incidents
    """).fetchone()[0]

    with connection:

        connection.execute("BEGIN IMMEDIATE")

        revision = incidents.transition(
            incident_id,
            "acknowledged",
            "analyst-test",
            "Initial review",
            1
        )

        revision = incidents.transition(
            incident_id,
            "investigating",
            "analyst-test",
            "Evidence investigation",
            revision
        )

        revision = incidents.transition(
            incident_id,
            "resolved",
            "analyst-test",
            "Investigation completed",
            revision
        )

        incidents.transition(
            incident_id,
            "closed",
            "analyst-test",
            "Final review completed",
            revision
        )

    row = connection.execute("""
        SELECT status, revision
        FROM security_incidents
    """).fetchone()

    assert row == ("closed", 5)


def test_invalid_transition(environment):

    connection, _, incidents, _ = environment

    ingest(environment)

    incident_id = connection.execute("""
        SELECT incident_id FROM security_incidents
    """).fetchone()[0]

    with pytest.raises(ValueError):

        with connection:

            connection.execute("BEGIN IMMEDIATE")

            incidents.transition(
                incident_id,
                "closed",
                "analyst-test",
                "Invalid direct closure",
                1
            )


def test_revision_conflict(environment):

    connection, _, incidents, _ = environment

    ingest(environment)

    incident_id = connection.execute("""
        SELECT incident_id FROM security_incidents
    """).fetchone()[0]

    with pytest.raises(IncidentConflictError):

        with connection:

            connection.execute("BEGIN IMMEDIATE")

            incidents.transition(
                incident_id,
                "acknowledged",
                "analyst-test",
                "Stale update",
                0
            )


def test_missing_provenance_rollback(environment):

    connection, storage, incidents, processor = environment

    snapshot, evidence = make_batch(processor)

    evidence["provenance"] = {}

    with pytest.raises(ValueError):

        with connection:

            connection.execute("BEGIN IMMEDIATE")

            storage.insert(snapshot)

            incidents.ingest_snapshot(
                snapshot,
                evidence,
                IDENTITY
            )

    assert count(connection, "cdcac_snapshots") == 0
    assert count(connection, "security_incidents") == 0
    assert count(connection, "incident_candidates") == 0


def test_append_only_audit(environment):

    connection, _, _, _ = environment

    ingest(environment)

    with pytest.raises(sqlite3.IntegrityError):

        with connection:

            connection.execute("""
                DELETE FROM incident_audit_log
            """)


@pytest.mark.parametrize(
    "value,expected",
    [
        (0, "medium"),
        (69.99, "medium"),
        (70, "high"),
        (84.99, "high"),
        (85, "critical"),
        (100, "critical")
    ]
)
def test_severity(value, expected):

    assert severity(value) == expected


@pytest.mark.parametrize(
    "value",
    [-1, 101, float("nan"), float("inf"), True]
)
def test_invalid_score(value):

    with pytest.raises(ValueError):

        severity(value)


from intelligence.cdcac.incident_pipeline import persist_cycle

from intelligence.cdcac.incident_analytics import (
    summary,
    incident_details
)


def test_atomic_cycle_processing(environment):

    connection, storage, incidents, processor = environment

    snapshot, evidence = make_batch(processor)

    result = persist_cycle(
        connection,
        storage,
        incidents,
        snapshot,
        evidence,
        IDENTITY
    )

    assert result["snapshot_inserted"] is True
    assert result["created"] == 1

    assert count(connection, "cdcac_snapshots") == 1
    assert count(connection, "security_incidents") == 1
    assert count(connection, "incident_candidates") == 1


def test_atomic_duplicate_snapshot(environment):

    connection, storage, incidents, processor = environment

    snapshot, evidence = make_batch(processor)

    for _ in range(2):

        result = persist_cycle(
            connection,
            storage,
            incidents,
            snapshot,
            evidence,
            IDENTITY
        )

    assert result["snapshot_inserted"] is False

    assert count(connection, "cdcac_snapshots") == 1
    assert count(connection, "security_incidents") == 1
    assert count(connection, "incident_audit_log") == 1


def test_atomic_cycle_rollback(environment):

    connection, storage, incidents, processor = environment

    snapshot, evidence = make_batch(processor)

    evidence["provenance"] = {}

    with pytest.raises(ValueError):

        persist_cycle(
            connection,
            storage,
            incidents,
            snapshot,
            evidence,
            IDENTITY
        )

    for table in (
        "cdcac_snapshots",
        "security_incidents",
        "incident_candidates",
        "incident_audit_log"
    ):

        assert count(connection, table) == 0


def test_normal_snapshot_creates_no_incident(environment):

    connection, storage, incidents, processor = environment

    evidence = {
        "status": "available",
        "observations": [],
        "communications": [],
        "provenance": {}
    }

    snapshot = processor.process(
        evidence,
        "zeek-test",
        "suricata-test",
        BASE
    )

    result = persist_cycle(
        connection,
        storage,
        incidents,
        snapshot,
        evidence,
        IDENTITY
    )

    assert result["snapshot_inserted"] is True
    assert result["created"] == 0

    assert count(connection, "security_incidents") == 0
    assert count(connection, "incident_candidates") == 0


def test_incident_persistence_across_restart(
    environment,
    tmp_path
):

    _, _, _, processor = environment

    database = tmp_path / "restart-test.db"

    snapshot, evidence = make_batch(processor)

    connection = sqlite3.connect(database)

    connection.execute("PRAGMA foreign_keys = ON")

    try:

        storage = CorrelationStorage(connection)
        incidents = IncidentStore(connection)

        persist_cycle(
            connection,
            storage,
            incidents,
            snapshot,
            evidence,
            IDENTITY
        )

        original_id = connection.execute("""
            SELECT incident_id
            FROM security_incidents
        """).fetchone()[0]

    finally:

        connection.close()

    connection = sqlite3.connect(database)

    connection.execute("PRAGMA foreign_keys = ON")

    try:

        storage = CorrelationStorage(connection)
        incidents = IncidentStore(connection)

        repeated = dict(snapshot)

        repeated["snapshot_id"] += "-restart"

        result = persist_cycle(
            connection,
            storage,
            incidents,
            repeated,
            evidence,
            IDENTITY
        )

        assert result["duplicate"] == 1

        assert count(connection, "security_incidents") == 1
        assert count(connection, "incident_candidates") == 1

        current_id = connection.execute("""
            SELECT incident_id
            FROM security_incidents
        """).fetchone()[0]

        assert original_id == current_id

    finally:

        connection.close()


def test_incident_analytics_summary(environment):

    connection, _, _, _ = environment

    connection.row_factory = sqlite3.Row

    ingest(environment)

    report = summary(connection)

    assert report["total_incidents"] == 1
    assert report["active_incidents"] == 1
    assert report["candidate_records"] == 1
    assert report["audit_records"] == 1
    assert report["status_distribution"] == {"open": 1}


def test_incident_investigation_report(environment):

    connection, _, _, _ = environment

    connection.row_factory = sqlite3.Row

    ingest(environment)

    incident_id = connection.execute("""
        SELECT incident_id
        FROM security_incidents
    """).fetchone()[0]

    report = incident_details(
        connection,
        incident_id
    )

    assert report["incident"]["incident_id"] == incident_id

    assert report["incident"]["device_path"] == [
        "IOT-005",
        "IOT-001",
        "IOT-003"
    ]

    assert len(report["recent_candidates"]) == 1

    assert len(report["recent_audit_history"]) == 1
