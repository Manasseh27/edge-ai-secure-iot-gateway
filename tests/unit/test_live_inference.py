import sqlite3

from datetime import datetime, timedelta, timezone

import pytest

from gateway.features.schema import (
    MODEL_FEATURES,
    FEATURE_SCHEMA_VERSION
)

from intelligence.inference.engine import (
    LiveInferenceEngine
)

from intelligence.inference.storage import (
    InferenceStorage
)


NOW = datetime(
    2026, 12, 16, 8, 0,
    tzinfo=timezone.utc
)


class FakeEnsemble:

    def evaluate(self, matrix):

        return [{
            "ensemble_percentile": 42.0,
            "anomaly_detected": False
        }]


class FakeRegistry:

    version = "1.0.0"

    manifest_hash = "test-manifest"

    models = {
        "IOT-001": FakeEnsemble()
    }

    def get(self, device_id):

        return self.models[device_id]


def vector(**overrides):

    result = {
        name: 0.0
        for name in MODEL_FEATURES
    }

    result.update({
        "device_id": "IOT-001",
        "window_start": (
            NOW - timedelta(seconds=70)
        ).isoformat(),
        "window_end": (
            NOW - timedelta(seconds=10)
        ).isoformat(),
        "capture_session": "test-session",
        "schema_version": FEATURE_SCHEMA_VERSION,
        "window_seconds": 60,
        "quality_status": "candidate",
        "missing_counter_observations": 0,
        "counter_regression_observations": 0,
        "traffic_observations": 10
    })

    result.update(overrides)

    return result


@pytest.fixture
def engine():

    return LiveInferenceEngine(
        FakeRegistry()
    )


def test_valid_live_inference(engine):

    result = engine.evaluate(
        vector(), NOW
    )

    assert result["inference_status"] == "scored"

    assert result["intelligence"]["ensemble_percentile"] == 42


@pytest.mark.parametrize(
    "overrides",
    [
        {"device_id": "UNKNOWN"},
        {"quality_status": "degraded"},
        {"schema_version": "invalid"},
        {"missing_counter_observations": 1},
        {"counter_regression_observations": 1},
        {"traffic_observations": 0},
        {"total_bytes": float("nan")},
        {"total_packets": -1},
        {"tcp_packet_ratio": 1.5},
        {"window_seconds": 30}
    ]
)
def test_invalid_observation_skipped(
    engine,
    overrides
):

    result = engine.evaluate(
        vector(**overrides),
        NOW
    )

    assert result["inference_status"] == "skipped"

    assert result["intelligence"] is None


def test_stale_observation(engine):

    result = engine.evaluate(
        vector(),
        NOW + timedelta(seconds=60)
    )

    assert "stale_observation" in result["rejection_reasons"]


def test_future_observation(engine):

    result = engine.evaluate(
        vector(),
        NOW - timedelta(seconds=20)
    )

    assert "future_observation" in result["rejection_reasons"]


def test_negative_log_ratio_allowed(engine):

    result = engine.evaluate(
        vector(tx_rx_byte_ratio=-5.0),
        NOW
    )

    assert result["inference_status"] == "scored"


def test_inference_latency(engine):

    result = engine.evaluate(
        vector(), NOW
    )

    assert result["inference_latency_ms"] >= 0


def test_persistent_inference(engine):

    connection = sqlite3.connect(":memory:")

    storage = InferenceStorage(connection)

    result = engine.evaluate(vector(), NOW)

    assert storage.insert(result)

    assert storage.exists(
        result["device_id"],
        result["window_end"],
        result["capture_session"],
        result["model_version"],
        result["model_manifest_sha256"]
    )

    connection.close()


def test_duplicate_inference_rejected(engine):

    connection = sqlite3.connect(":memory:")

    storage = InferenceStorage(connection)

    result = engine.evaluate(vector(), NOW)

    assert storage.insert(result)

    assert not storage.insert(result)

    connection.close()


def test_skipped_inference_is_not_normal(engine):

    connection = sqlite3.connect(":memory:")

    storage = InferenceStorage(connection)

    result = engine.evaluate(
        vector(quality_status="degraded"),
        NOW
    )

    storage.insert(result)

    row = connection.execute("""
        SELECT ensemble_percentile, anomaly_detected
        FROM inference_results
    """).fetchone()

    assert row == (None, None)

    connection.close()
