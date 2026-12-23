import random

import pytest

from simulation.scenarios.cdcac_benchmark import (
    SCENARIOS,
    load_configuration,
    generate_scenario,
    build_algorithms,
    calculate_metrics,
    percentile,
    run_benchmark
)

from simulation.scenarios.cdcac_benchmark_analysis import (
    analyze,
    validate_records
)


@pytest.fixture
def configuration():
    return load_configuration()


@pytest.fixture
def records(configuration):

    rows, _ = run_benchmark(
        configuration,
        seed=42,
        trials=2
    )

    return rows


def test_scenario_generation_reproducible():

    first = generate_scenario(
        "valid_multi_device_chain",
        0,
        random.Random(42)
    )

    second = generate_scenario(
        "valid_multi_device_chain",
        0,
        random.Random(42)
    )

    assert first == second


def test_algorithm_count(configuration):

    assert len(build_algorithms(configuration)) == 4


def test_benchmark_sample_count(records):

    assert len(records) == len(SCENARIOS) * 2 * 4


def test_configuration_not_modified(configuration):

    from copy import deepcopy

    original = deepcopy(configuration)

    build_algorithms(configuration)

    assert configuration == original


def test_confusion_matrix():

    records = [
        {
            "ground_truth": truth,
            "detected": detected,
            "latency_ms": 0.1
        }
        for truth, detected in (
            (True, True),
            (False, False),
            (False, True),
            (True, False)
        )
    ]

    result = calculate_metrics(records)

    assert result["true_positive"] == 1
    assert result["true_negative"] == 1
    assert result["false_positive"] == 1
    assert result["false_negative"] == 1

    assert result["precision"] == 0.5
    assert result["recall"] == 0.5
    assert result["f1_score"] == 0.5


def test_percentile_calculation():

    assert percentile([0, 10], 50) == 5
    assert percentile([0, 10], 95) == pytest.approx(9.5)


def test_duplicate_record_rejected(records):

    with pytest.raises(ValueError, match="Duplicate"):

        validate_records(records + [records[0]], 2)


def test_missing_record_rejected(records):

    with pytest.raises(ValueError, match="Incomplete"):

        validate_records(records[:-1], 2)


def test_scenario_analysis(records):

    report = analyze(records, 2)

    assert len(report["scenario_results"]) == 36

    for comparison in report["paired_comparisons"].values():

        assert sum(comparison.values()) == 18


def test_valid_chain_detected(configuration):

    scenario = generate_scenario(
        "valid_multi_device_chain",
        0,
        random.Random(42)
    )

    detector = build_algorithms(
        configuration
    )["proposed_cdcac"]

    assert detector(
        scenario["observations"],
        scenario["communications"]
    )


def test_incomplete_evidence_rejected(configuration):

    scenario = generate_scenario(
        "incomplete_sensor_visibility",
        0,
        random.Random(42)
    )

    detector = build_algorithms(
        configuration
    )["proposed_cdcac"]

    assert not detector(
        scenario["observations"],
        scenario["communications"]
    )
