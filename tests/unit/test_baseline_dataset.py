import pytest

from datetime import datetime, timedelta, timezone

from gateway.features.schema import DeviceFeatureVector

from gateway.features.window_engine import utc_string

from intelligence.training.qualification import (
    qualify_vector
)

from intelligence.training.splitting import (
    chronological_split
)

from intelligence.training.dataset_builder import (
    profile_features,
    sha256_file,
    write_csv
)


START = datetime(
    2026, 12, 16, 7, 0,
    tzinfo=timezone.utc
)


BOUNDARY = {
    "capture_session": "test-session",
    "accounting_corrected_at": utc_string(
        START - timedelta(minutes=5)
    ),
    "collection_started_at": utc_string(START)
}


def vector(index=0, **overrides):

    start = START + timedelta(seconds=index * 5)

    end = start + timedelta(seconds=60)

    data = DeviceFeatureVector(
        device_id="IOT-001",
        window_start=utc_string(start),
        window_end=utc_string(end),
        window_seconds=60,
        capture_session="test-session"
    ).to_dict()

    data.update({
        "quality_status": "candidate",
        "traffic_observations": 12,
        "tx_bytes": 1000,
        "rx_bytes": 100,
        "total_bytes": 1100,
        "tx_packets": 10,
        "rx_packets": 2,
        "total_packets": 12
    })

    data.update(overrides)

    return data


def test_valid_vector_qualified():

    passed, reasons = qualify_vector(
        vector(),
        BOUNDARY
    )

    assert passed
    assert not reasons


@pytest.mark.parametrize(
    "overrides,expected",
    [
        (
            {"capture_session": "old"},
            "capture_session_mismatch"
        ),
        (
            {"quality_status": "degraded"},
            "quality_not_candidate"
        ),
        (
            {"ids_alerts": 1},
            "ids_alert_present"
        ),
        (
            {"missing_counter_observations": 1},
            "missing_counters"
        ),
        (
            {"counter_regression_observations": 1},
            "counter_regressions"
        ),
        (
            {"total_bytes": 2000},
            "inconsistent_byte_totals"
        ),
        (
            {"total_packets": 100},
            "inconsistent_packet_totals"
        ),
        (
            {"traffic_observations": 1},
            "insufficient_observations"
        ),
        (
            {"tx_bytes_per_second": float("nan")},
            "invalid_feature:tx_bytes_per_second"
        ),
        (
            {"tcp_packet_ratio": 1.5},
            "invalid_ratio:tcp_packet_ratio"
        )
    ]
)
def test_invalid_vector_rejected(
    overrides,
    expected
):

    passed, reasons = qualify_vector(
        vector(**overrides),
        BOUNDARY
    )

    assert not passed
    assert expected in reasons


def test_pre_collection_vector_rejected():

    passed, reasons = qualify_vector(
        vector(index=-1),
        BOUNDARY
    )

    assert not passed

    assert "pre_collection_window" in reasons


def test_http_without_packets_rejected():

    passed, reasons = qualify_vector(
        vector(
            http_requests=5,
            tx_packets=0,
            rx_packets=0,
            total_packets=0
        ),
        BOUNDARY
    )

    assert not passed

    assert "http_without_packets" in reasons


def test_negative_log_ratio_allowed():

    passed, reasons = qualify_vector(
        vector(tx_rx_byte_ratio=-3.0),
        BOUNDARY
    )

    assert passed


def test_chronological_split():

    vectors = [
        vector(index)
        for index in range(360)
    ]

    split = chronological_split(vectors)

    assert len(split["train"]) == 252

    assert split["calibration"]
    assert split["test"]

    assert (
        split["train"][-1]["window_end"]
        <= split["calibration"][0]["window_start"]
    )

    assert (
        split["calibration"][-1]["window_end"]
        <= split["test"][0]["window_start"]
    )


def test_no_duplicate_partition_members():

    split = chronological_split([
        vector(index)
        for index in range(360)
    ])

    timestamps = [

        item["window_end"]

        for partition in split.values()

        for item in partition

    ]

    assert len(timestamps) == len(set(timestamps))


def test_empty_dataset():

    assert chronological_split([]) == {
        "train": [],
        "calibration": [],
        "test": []
    }


def test_feature_profile():

    profile = profile_features([
        vector(tx_bytes=100),
        vector(tx_bytes=200)
    ])

    assert profile["tx_bytes"]["mean"] == 150

    assert not profile["tx_bytes"]["constant"]


def test_constant_feature_detection():

    profile = profile_features([
        vector(),
        vector()
    ])

    assert profile["tx_bytes"]["constant"]


def test_csv_export_and_hash(tmp_path):

    path = tmp_path / "dataset.csv"

    write_csv(path, [vector()])

    assert path.exists()

    digest = sha256_file(path)

    assert len(digest) == 64

    assert digest == sha256_file(path)


@pytest.mark.parametrize(
    "sample_count,expected_training",
    [
        (10, 7),
        (100, 70),
        (300, 210),
        (360, 252),
        (720, 504),
        (17280, 12096),
        (101, 70)
    ]
)
def test_split_decimal_precision(
    sample_count,
    expected_training
):

    vectors = [
        vector(index)
        for index in range(sample_count)
    ]

    split = chronological_split(vectors)

    assert len(split["train"]) == expected_training
