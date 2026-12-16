import argparse
import csv
import json
import math

from datetime import timedelta
from pathlib import Path

from gateway.features.schema import MODEL_FEATURES

from intelligence.training.baseline_boundary import (
    parse_timestamp
)

from intelligence.training.dataset_builder import (
    sha256_file
)


PARTITIONS = (
    "train",
    "calibration",
    "test"
)

EXPECTED_COLUMNS = [
    "device_id",
    "window_start",
    "window_end",
    "capture_session"
] + list(MODEL_FEATURES)


def validate_partition(
    path,
    device_id,
    session,
    expected_count
):

    timestamps = set()
    previous_end = None
    rows = []

    with path.open(
        newline="",
        encoding="utf-8"
    ) as file:

        reader = csv.DictReader(file)

        if reader.fieldnames != EXPECTED_COLUMNS:

            raise ValueError(
                f"Invalid CSV schema: {path}"
            )

        for row in reader:

            if row["device_id"] != device_id:

                raise ValueError(
                    f"Device identity mismatch: {path}"
                )

            if row["capture_session"] != session:

                raise ValueError(
                    f"Capture session mismatch: {path}"
                )

            start = parse_timestamp(
                row["window_start"]
            )

            end = parse_timestamp(
                row["window_end"]
            )

            if end - start != timedelta(seconds=60):

                raise ValueError(
                    f"Invalid window duration: {path}"
                )

            if end in timestamps:

                raise ValueError(
                    f"Duplicate window: {path}"
                )

            if (
                previous_end is not None
                and end <= previous_end
            ):

                raise ValueError(
                    f"Nonchronological dataset: {path}"
                )

            timestamps.add(end)

            previous_end = end

            for feature in MODEL_FEATURES:

                value = float(row[feature])

                if not math.isfinite(value):

                    raise ValueError(
                        f"Nonfinite feature {feature}: {path}"
                    )

                if (
                    feature != "tx_rx_byte_ratio"
                    and value < 0
                ):

                    raise ValueError(
                        f"Negative feature {feature}: {path}"
                    )

            rows.append((start, end))

    if len(rows) != expected_count:

        raise ValueError(
            f"Sample count mismatch: {path}"
        )

    if not rows:

        raise ValueError(
            f"Empty dataset partition: {path}"
        )

    return {
        "count": len(rows),
        "first_start": rows[0][0],
        "last_end": rows[-1][1]
    }


def validate_dataset(directory):

    directory = Path(directory).resolve()

    manifest = json.loads(
        (directory / "manifest.json").read_text()
    )

    if manifest["model_features"] != list(MODEL_FEATURES):

        raise ValueError(
            "Manifest feature schema mismatch"
        )

    experiment = manifest["experiment"]

    session = experiment["capture_session"]

    collection_start = parse_timestamp(
        experiment["collection_started_at"]
    )

    correction = parse_timestamp(
        experiment["accounting_corrected_at"]
    )

    collection_end = parse_timestamp(
        manifest["collection_end"]
    )

    earliest_start = max(
        collection_start,
        correction
    )

    expected_devices = {
        "IOT-001",
        "IOT-002",
        "IOT-003",
        "IOT-004",
        "IOT-005"
    }

    if set(manifest["devices"]) != expected_devices:

        raise ValueError(
            "Incomplete or unexpected device inventory"
        )

    expected_files = {

        f"{device}/{partition}.csv"

        for device in expected_devices
        for partition in PARTITIONS

    } | {

        f"{device}/profile.json"

        for device in expected_devices

    }

    if set(manifest["files"]) != expected_files:

        raise ValueError(
            "Manifest file inventory mismatch"
        )

    for relative, expected_hash in manifest["files"].items():

        path = directory / relative

        if not path.is_file():

            raise ValueError(
                f"Missing dataset file: {relative}"
            )

        if not path.resolve().is_relative_to(directory):

            raise ValueError(
                f"Invalid dataset path: {relative}"
            )

        if sha256_file(path) != expected_hash:

            raise ValueError(
                f"SHA-256 mismatch: {relative}"
            )

    print("[PASS] All dataset file hashes verified")

    total_samples = 0

    results = {}

    for device_id in sorted(expected_devices):

        device = manifest["devices"][device_id]

        previous = None

        results[device_id] = {}

        for partition in PARTITIONS:

            path = (
                directory
                / device_id
                / f"{partition}.csv"
            )

            result = validate_partition(
                path,
                device_id,
                session,
                device["partitions"][partition]
            )

            if result["first_start"] < earliest_start:

                raise ValueError(
                    f"Historical data detected: {path}"
                )

            if result["last_end"] > collection_end:

                raise ValueError(
                    f"Collection boundary exceeded: {path}"
                )

            if (
                previous is not None
                and result["first_start"]
                < previous["last_end"]
            ):

                raise ValueError(
                    f"Overlapping dataset partitions: {path}"
                )

            previous = result

            total_samples += result["count"]

            results[device_id][partition] = (
                result["count"]
            )

        print(
            f"[PASS] {device_id}: "
            f"{results[device_id]}"
        )

    return {
        "dataset_version": manifest["dataset_version"],
        "devices": len(expected_devices),
        "verified_files": len(expected_files),
        "total_samples": total_samples,
        "partitions": results
    }


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        default="datasets/baseline/v1.0.0"
    )

    args = parser.parse_args()

    print("=" * 75)
    print("EDGE AI SECURE IoT GATEWAY")
    print("BASELINE DATASET INTEGRITY VALIDATION")
    print("=" * 75)

    try:

        result = validate_dataset(args.dataset)

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:

        print(f"[FAIL] {error}")

        return 1

    print(json.dumps(result, indent=2))

    print("\n[PASS] Dataset integrity validation complete")

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
