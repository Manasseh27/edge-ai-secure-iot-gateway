import sqlite3

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from intelligence.risk.engine import RiskEngine

from intelligence.risk.persistence import (
    PersistenceTracker
)

from intelligence.risk.storage import RiskStorage


ROOT = Path(__file__).resolve().parents[2]

NOW = datetime(
    2026, 12, 16, 8, 0,
    tzinfo=timezone.utc
)


@pytest.fixture
def engine():

    configuration = yaml.safe_load(
        (ROOT / "config/risk.yaml").read_text()
    )["risk"]

    return RiskEngine(configuration)


def inference(
    percentile=50,
    statistical=False,
    violations=0,
    alerts=0,
    scored=True
):

    return {
        "device_id": "IOT-001",
        "capture_session": "test-session",
        "window_end": NOW.isoformat(),
        "model_version": "1.0.0",
        "model_manifest_sha256": "test-hash",
        "inference_status": (
            "scored" if scored else "skipped"
        ),
        "ids_alerts": alerts,
        "intelligence": {
            "ensemble_percentile": percentile,
            "statistical_anomaly": statistical,
            "invariant_anomaly": violations > 0,
            "anomaly_detected": (
                statistical or violations > 0
            ),
            "invariant_details": {
                "violation_count": violations
            }
        } if scored else None
    }


def test_normal_behavior(engine):

    result = engine.evaluate(
        inference(), now=NOW
    )

    assert result["risk_score"] == 0

    assert result["risk_level"] == "normal"


def test_high_percentile_without_flag(engine):

    result = engine.evaluate(
        inference(percentile=90),
        now=NOW
    )

    assert result["risk_score"] == 0


def test_statistical_anomaly_only(engine):

    result = engine.evaluate(
        inference(100, True),
        now=NOW
    )

    assert result["risk_score"] == 25

    assert not result["containment_candidate"]


def test_persistent_statistical_anomaly(engine):

    result = engine.evaluate(
        inference(100, True),
        consecutive_windows=6,
        now=NOW
    )

    assert result["risk_score"] == 35

    assert result["risk_level"] == "elevated"


def test_invariant_evidence(engine):

    result = engine.evaluate(
        inference(violations=3),
        now=NOW
    )

    assert result["risk_score"] == 30


def test_ids_evidence(engine):

    result = engine.evaluate(
        inference(alerts=3),
        now=NOW
    )

    assert result["risk_score"] == 35


def test_combined_evidence(engine):

    result = engine.evaluate(
        inference(100, True, 3, 3),
        consecutive_windows=6,
        now=NOW
    )

    assert result["risk_score"] == 100

    assert result["risk_level"] == "critical"

    assert result["containment_candidate"]


def test_automatic_quarantine_disabled(engine):

    result = engine.evaluate(
        inference(100, True, 3, 3),
        consecutive_windows=6,
        now=NOW
    )

    assert not result["automatic_quarantine"]


def test_unavailable_intelligence(engine):

    result = engine.evaluate(
        inference(scored=False),
        now=NOW
    )

    assert result["risk_score"] is None

    assert result["risk_level"] == "unknown"


def test_stale_intelligence(engine):

    result = engine.evaluate(
        inference(),
        now=NOW + timedelta(seconds=60)
    )

    assert result["risk_level"] == "unknown"


def test_future_intelligence(engine):

    result = engine.evaluate(
        inference(),
        now=NOW - timedelta(seconds=5)
    )

    assert result["risk_level"] == "unknown"


@pytest.mark.parametrize(
    "score,expected",
    [
        (0, "normal"),
        (30, "normal"),
        (31, "elevated"),
        (50, "elevated"),
        (51, "suspicious"),
        (70, "suspicious"),
        (71, "high"),
        (85, "high"),
        (86, "critical"),
        (100, "critical")
    ]
)
def test_risk_classification(engine, score, expected):

    assert engine.classify(score) == expected


def test_persistence_increases():

    tracker = PersistenceTracker()

    for index in range(3):

        count = tracker.update(
            "IOT-001",
            "session",
            (
                NOW + timedelta(seconds=index * 5)
            ).isoformat(),
            True
        )

    assert count == 3


def test_persistence_resets_on_normal():

    tracker = PersistenceTracker()

    tracker.update(
        "IOT-001",
        "session",
        NOW.isoformat(),
        True
    )

    count = tracker.update(
        "IOT-001",
        "session",
        (NOW + timedelta(seconds=5)).isoformat(),
        False
    )

    assert count == 0


def test_persistence_resets_after_gap():

    tracker = PersistenceTracker()

    tracker.update(
        "IOT-001",
        "session",
        NOW.isoformat(),
        True
    )

    count = tracker.update(
        "IOT-001",
        "session",
        (NOW + timedelta(seconds=30)).isoformat(),
        True
    )

    assert count == 1


def test_duplicate_window_not_counted():

    tracker = PersistenceTracker()

    for _ in range(3):

        count = tracker.update(
            "IOT-001",
            "session",
            NOW.isoformat(),
            True
        )

    assert count == 1


def test_session_isolation():

    tracker = PersistenceTracker()

    tracker.update(
        "IOT-001",
        "session-a",
        NOW.isoformat(),
        True
    )

    count = tracker.update(
        "IOT-001",
        "session-b",
        NOW.isoformat(),
        True
    )

    assert count == 1


def test_risk_storage(engine):

    connection = sqlite3.connect(":memory:")

    storage = RiskStorage(connection)

    result = engine.evaluate(
        inference(), now=NOW
    )

    assert storage.insert(result)

    assert not storage.insert(result)

    connection.close()


def test_unknown_risk_storage(engine):

    connection = sqlite3.connect(":memory:")

    storage = RiskStorage(connection)

    result = engine.evaluate(
        inference(scored=False),
        now=NOW
    )

    storage.insert(result)

    row = connection.execute("""
        SELECT risk_score, risk_level
        FROM risk_results
    """).fetchone()

    assert row == (None, "unknown")

    connection.close()
