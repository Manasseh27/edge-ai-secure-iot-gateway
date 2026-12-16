from decimal import Decimal
from datetime import timedelta

from intelligence.training.baseline_boundary import (
    parse_timestamp
)


def chronological_split(
    vectors,
    training_ratio=0.70,
    calibration_ratio=0.15,
    boundary_gap_seconds=60
):

    if not (
        0 < training_ratio < 1
        and 0 < calibration_ratio < 1
        and training_ratio + calibration_ratio < 1
    ):

        raise ValueError("Invalid split ratios")

    if boundary_gap_seconds < 0:

        raise ValueError("Invalid boundary gap")

    ordered = sorted(
        vectors,
        key=lambda vector: parse_timestamp(
            vector["window_end"]
        )
    )

    if not ordered:

        return {
            "train": [],
            "calibration": [],
            "test": []
        }

    count = len(ordered)

    training_fraction = Decimal(str(training_ratio))

    calibration_fraction = Decimal(str(calibration_ratio))

    train_end = int(
        Decimal(count) * training_fraction
    )

    calibration_end = int(
        Decimal(count)
        * (training_fraction + calibration_fraction)
    )

    train = ordered[:train_end]

    calibration = ordered[
        train_end:calibration_end
    ]

    test = ordered[calibration_end:]

    gap = timedelta(
        seconds=boundary_gap_seconds
    )

    if train:

        earliest_calibration = parse_timestamp(
            train[-1]["window_end"]
        ) + gap

        calibration = [

            vector for vector in calibration

            if parse_timestamp(
                vector["window_end"]
            ) >= earliest_calibration

        ]

    if calibration:

        previous_end = parse_timestamp(
            calibration[-1]["window_end"]
        )

    elif train:

        previous_end = parse_timestamp(
            train[-1]["window_end"]
        )

    else:

        previous_end = None

    if previous_end is not None:

        earliest_test = previous_end + gap

        test = [

            vector for vector in test

            if parse_timestamp(
                vector["window_end"]
            ) >= earliest_test

        ]

    return {
        "train": train,
        "calibration": calibration,
        "test": test
    }
