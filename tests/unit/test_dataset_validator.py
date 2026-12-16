import csv

import pytest

from datetime import datetime, timedelta, timezone

from gateway.features.schema import MODEL_FEATURES

from gateway.features.window_engine import utc_string

from intelligence.training.dataset_validator import (
    validate_partition,
    EXPECTED_COLUMNS
)


START = datetime(
    2026, 12, 16, 7, 0,
    tzinfo=timezone.utc
)


def sample(index=0, **overrides):

    start = START + timedelta(seconds=index * 5)

    row = {
        "device_id": "IOT-001",
        "window_start": utc_string(start),
        "window_end": utc_string(
            start + timedelta(seconds=60)
        ),
        "capture_session": "test-session"
    }

    row.update(
        dict.fromkeys(MODEL_FEATURES, 0)
    )

    row.update(overrides)

    return row


def write_partition(path, rows):

    with path.open("w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=EXPECTED_COLUMNS
        )

        writer.writeheader()
        writer.writerows(rows)

    return path


def validate(path, count=1):

    return validate_partition(
        path,
        "IOT-001",
        "test-session",
        count
    )


def test_valid_partition(tmp_path):

    path = write_partition(
        tmp_path / "train.csv",
        [sample(0), sample(1)]
    )

    assert validate(path, 2)["count"] == 2


@pytest.mark.parametrize(
    "overrides, message",
    [
        (
            {"device_id": "IOT-002"},
            "Device identity mismatch"
        ),
        (
            {"capture_session": "old-session"},
            "Capture session mismatch"
        ),
        (
            {"total_bytes": "nan"},
            "Nonfinite feature"
        ),
        (
            {"total_bytes": -100},
            "Negative feature"
        ),
        (
            {"window_end": utc_string(START)},
            "Invalid window duration"
        )
    ]
)
def test_invalid_partition(
    tmp_path,
    overrides,
    message
):

    path = write_partition(
        tmp_path / "train.csv",
        [sample(**overrides)]
    )

    with pytest.raises(
        ValueError,
        match=message
    ):

        validate(path)


def test_duplicate_window_rejected(tmp_path):

    path = write_partition(
        tmp_path / "train.csv",
        [sample(0), sample(0)]
    )

    with pytest.raises(
        ValueError,
        match="Duplicate window"
    ):

        validate(path, 2)


def test_nonchronological_window_rejected(tmp_path):

    path = write_partition(
        tmp_path / "train.csv",
        [sample(2), sample(1)]
    )

    with pytest.raises(
        ValueError,
        match="Nonchronological"
    ):

        validate(path, 2)


def test_sample_count_mismatch(tmp_path):

    path = write_partition(
        tmp_path / "train.csv",
        [sample()]
    )

    with pytest.raises(
        ValueError,
        match="Sample count mismatch"
    ):

        validate(path, 2)


def test_negative_log_ratio_allowed(tmp_path):

    path = write_partition(
        tmp_path / "train.csv",
        [sample(tx_rx_byte_ratio=-3.5)]
    )

    assert validate(path)["count"] == 1


def test_empty_partition_rejected(tmp_path):

    path = write_partition(
        tmp_path / "train.csv",
        []
    )

    with pytest.raises(
        ValueError,
        match="Empty dataset partition"
    ):

        validate(path, 0)


def test_invalid_csv_schema(tmp_path):

    path = tmp_path / "train.csv"

    path.write_text("invalid_column\n123\n")

    with pytest.raises(
        ValueError,
        match="Invalid CSV schema"
    ):

        validate(path)
