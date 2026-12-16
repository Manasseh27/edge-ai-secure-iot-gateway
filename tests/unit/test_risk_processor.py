import sqlite3

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from intelligence.risk.processor import RiskProcessor


ROOT = Path(__file__).resolve().parents[2]

NOW = datetime(
    2026, 12, 16, 8, 0,
    tzinfo=timezone.utc
)


@pytest.fixture
def configuration():

    return yaml.safe_load(
        (ROOT / "config/risk.yaml").read_text()
    )["risk"]


@pytest.fixture
def connection():

    database = sqlite3.connect(":memory:")

    yield database

    database.close()


@pytest.fixture
def processor(connection, configuration):

    return RiskProcessor(
        connection,
        configuration
    )


def inference(
    offset=0,
    anomaly=True,
    session="session-a",
    device="IOT-001",
    model="1.0.0",
    manifest="manifest-a",
    scored=True
):

    timestamp = NOW + timedelta(seconds=offset)

    return {
        "device_id": device,
        "capture_session": session,
        "window_end": timestamp.isoformat(),
        "model_version": model,
        "model_manifest_sha256": manifest,
        "inference_status": (
            "scored" if scored else "skipped"
        ),
        "quality_status": "candidate",
        "ids_alerts": 0,
        "intelligence": {
            "ensemble_percentile": 100 if anomaly else 40,
            "statistical_anomaly": anomaly,
            "invariant_anomaly": False,
            "anomaly_detected": anomaly,
            "invariant_details": {
                "violation_count": 0
            },
            "model_percentiles": {},
            "reconstruction_explanations": []
        } if scored else None
    }


def process(processor, offset=0, **kwargs):

    return processor.process(
        inference(offset, **kwargs),
        now=NOW + timedelta(seconds=offset)
    )


def test_first_anomaly(processor):

    result = process(processor)

    assert result["risk_score"] == 25

    assert result["consecutive_anomalous_windows"] == 1


def test_persistence_accumulates(processor):

    for offset in (0, 5, 10):

        result = process(processor, offset)

    assert result["consecutive_anomalous_windows"] == 3

    assert result["risk_score"] == 30


def test_persistence_is_capped(processor):

    for offset in range(0, 50, 5):

        result = process(processor, offset)

    assert result["consecutive_anomalous_windows"] == 6

    assert result["risk_score"] == 35


def test_duplicate_assessment(processor):

    assert process(processor) is not None

    assert process(processor) is None


def test_restart_safe_persistence(
    processor,
    connection,
    configuration
):

    process(processor, 0)

    process(processor, 5)

    connection.commit()

    restarted = RiskProcessor(
        connection,
        configuration
    )

    result = process(restarted, 10)

    assert result["consecutive_anomalous_windows"] == 3


def test_normal_resets_persistence(processor):

    process(processor, 0)

    process(processor, 5)

    normal = process(
        processor, 10, anomaly=False
    )

    assert normal["consecutive_anomalous_windows"] == 0

    result = process(processor, 15)

    assert result["consecutive_anomalous_windows"] == 1


def test_gap_resets_persistence(processor):

    process(processor, 0)

    result = process(processor, 30)

    assert result["consecutive_anomalous_windows"] == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"session": "session-b"},
        {"device": "IOT-002"},
        {"model": "2.0.0"},
        {"manifest": "manifest-b"}
    ]
)
def test_persistence_identity_isolation(
    processor,
    overrides
):

    process(processor, 0)

    process(processor, 5)

    result = process(
        processor,
        10,
        **overrides
    )

    assert result["consecutive_anomalous_windows"] == 1


def test_skipped_observation_resets_state(processor):

    process(processor, 0)

    skipped = process(
        processor, 5, scored=False
    )

    assert skipped["risk_score"] is None

    assert skipped["consecutive_anomalous_windows"] == 0

    result = process(processor, 10)

    assert result["consecutive_anomalous_windows"] == 1


def test_stale_observation_resets_state(processor):

    result = processor.process(
        inference(),
        now=NOW + timedelta(seconds=120)
    )

    assert result["risk_level"] == "unknown"

    assert result["consecutive_anomalous_windows"] == 0


def test_evidence_preserved(processor):

    result = process(processor)

    assert result["evidence"]["ensemble_percentile"] == 100

    assert result["evidence"]["statistical_anomaly"]

    assert result["evidence"]["ids_alerts"] == 0


def test_transaction_rollback(
    processor,
    connection
):

    process(processor)

    connection.rollback()

    count = connection.execute("""
        SELECT COUNT(*)
        FROM risk_results
    """).fetchone()[0]

    assert count == 0


def test_policy_version_isolation(
    processor,
    connection,
    configuration
):

    process(processor, 0)

    process(processor, 5)

    connection.commit()

    updated = {
        **configuration,
        "policy_version": "2.0.0"
    }

    new_processor = RiskProcessor(
        connection,
        updated
    )

    result = process(new_processor, 10)

    assert result["consecutive_anomalous_windows"] == 1
